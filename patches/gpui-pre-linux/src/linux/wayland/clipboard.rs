use std::{
    fs::File,
    io::{ErrorKind, Write},
    os::fd::{AsRawFd, BorrowedFd, OwnedFd},
};

use calloop::{LoopHandle, PostAction};
use filedescriptor::Pipe;
use strum::IntoEnumIterator;
use wayland_client::{Connection, protocol::wl_data_offer::WlDataOffer};
use wayland_protocols::wp::primary_selection::zv1::client::zwp_primary_selection_offer_v1::ZwpPrimarySelectionOfferV1;

use crate::linux::platform::{PIPE_READ_TIMEOUT, read_fd_with_timeout};
use gpui::{ClipboardEntry, ClipboardItem, Image, ImageFormat, hash};

/// Text mime types that we'll offer to other programs.
pub(crate) const TEXT_MIME_TYPES: [&str; 3] =
    ["text/plain;charset=utf-8", "UTF8_STRING", "text/plain"];
pub(crate) const FILE_LIST_MIME_TYPE: &str = "text/uri-list";

/// Text mime types that we'll accept from other programs.
pub(crate) const ALLOWED_TEXT_MIME_TYPES: [&str; 3] =
    ["text/plain;charset=utf-8", "UTF8_STRING", "text/plain"];

pub(crate) struct Clipboard {
    connection: Connection,
    loop_handle: LoopHandle<'static, ()>,
    self_mime: String,

    // Internal clipboard
    contents: Option<ClipboardItem>,
    primary_contents: Option<ClipboardItem>,

    // External clipboard
    cached_read: Option<ClipboardItem>,
    current_offer: Option<DataOffer<WlDataOffer>>,
    cached_primary_read: Option<ClipboardItem>,
    current_primary_offer: Option<DataOffer<ZwpPrimarySelectionOfferV1>>,
}

pub(crate) trait ReceiveData {
    fn receive_data(&self, mime_type: String, fd: BorrowedFd<'_>);
}

impl ReceiveData for WlDataOffer {
    fn receive_data(&self, mime_type: String, fd: BorrowedFd<'_>) {
        self.receive(mime_type, fd);
    }
}

impl ReceiveData for ZwpPrimarySelectionOfferV1 {
    fn receive_data(&self, mime_type: String, fd: BorrowedFd<'_>) {
        self.receive(mime_type, fd);
    }
}

#[derive(Clone, Debug)]
/// Wrapper for `WlDataOffer` and `ZwpPrimarySelectionOfferV1`, used to help track mime types.
pub(crate) struct DataOffer<T: ReceiveData> {
    pub inner: T,
    mime_types: Vec<String>,
}

impl<T: ReceiveData> DataOffer<T> {
    pub fn new(offer: T) -> Self {
        Self {
            inner: offer,
            mime_types: Vec::new(),
        }
    }

    pub fn add_mime_type(&mut self, mime_type: String) {
        self.mime_types.push(mime_type)
    }

    fn has_mime_type(&self, mime_type: &str) -> bool {
        self.mime_types.iter().any(|t| t == mime_type)
    }

    fn read_bytes(&self, connection: &Connection, mime_type: &str) -> Option<Vec<u8>> {
        let pipe = match Pipe::new() {
            Ok(pipe) => pipe,
            Err(err) => {
                log::error!("failed to create clipboard pipe: {err:?}");
                return None;
            }
        };
        self.inner.receive_data(mime_type.to_string(), unsafe {
            BorrowedFd::borrow_raw(pipe.write.as_raw_fd())
        });
        let fd = pipe.read;
        drop(pipe.write);

        if let Err(err) = connection.flush() {
            log::error!("failed to flush Wayland connection for clipboard read: {err:?}");
            return None;
        }

        match read_fd_with_timeout(fd, PIPE_READ_TIMEOUT) {
            Ok(bytes) => Some(bytes),
            Err(err) => {
                log::error!("error reading clipboard pipe: {err:?}");
                None
            }
        }
    }

    fn preferred_text_mime_type(&self) -> Option<&'static str> {
        ALLOWED_TEXT_MIME_TYPES
            .iter()
            .copied()
            .find(|&allowed| self.has_mime_type(allowed))
    }

    fn read_text(&self, connection: &Connection) -> Option<ClipboardItem> {
        let mime_type = self.preferred_text_mime_type()?;
        let bytes = self.read_bytes(connection, mime_type)?;
        let text_content = match String::from_utf8(bytes) {
            Ok(content) => content,
            Err(e) => {
                log::error!("Failed to convert clipboard content to UTF-8: {}", e);
                return None;
            }
        };

        // Normalize the text to unix line endings, otherwise
        // copying from eg: firefox inserts a lot of blank
        // lines, and that is super annoying.
        let result = text_content.replace("\r\n", "\n");
        Some(ClipboardItem::new_string(result))
    }

    fn read_image(&self, connection: &Connection) -> Option<ClipboardItem> {
        for format in ImageFormat::iter() {
            let mime_type = format.mime_type();
            if !self.has_mime_type(mime_type) {
                continue;
            }

            if let Some(bytes) = self.read_bytes(connection, mime_type) {
                let id = hash(&bytes);
                return Some(ClipboardItem {
                    entries: vec![ClipboardEntry::Image(Image { format, bytes, id })],
                });
            }
        }
        None
    }
}

impl Clipboard {
    pub fn new(connection: Connection, loop_handle: LoopHandle<'static, ()>) -> Self {
        Self {
            connection,
            loop_handle,
            self_mime: format!("pid/{}", std::process::id()),

            contents: None,
            primary_contents: None,

            cached_read: None,
            current_offer: None,
            cached_primary_read: None,
            current_primary_offer: None,
        }
    }

    pub fn set(&mut self, item: ClipboardItem) {
        self.contents = Some(item);
    }

    pub fn set_primary(&mut self, item: ClipboardItem) {
        self.primary_contents = Some(item);
    }

    pub fn set_offer(&mut self, data_offer: Option<DataOffer<WlDataOffer>>) {
        self.cached_read = None;
        self.current_offer = data_offer;
    }

    pub fn set_primary_offer(&mut self, data_offer: Option<DataOffer<ZwpPrimarySelectionOfferV1>>) {
        self.cached_primary_read = None;
        self.current_primary_offer = data_offer;
    }

    pub fn self_mime(&self) -> String {
        self.self_mime.clone()
    }

    pub fn send(&self, _mime_type: String, fd: OwnedFd) {
        if let Some(text) = self.contents.as_ref().and_then(|contents| contents.text()) {
            self.send_bytes(fd, text.as_bytes().to_owned());
        }
    }

    pub fn send_primary(&self, _mime_type: String, fd: OwnedFd) {
        if let Some(text) = self
            .primary_contents
            .as_ref()
            .and_then(|contents| contents.text())
        {
            self.send_bytes(fd, text.as_bytes().to_owned());
        }
    }

    pub fn read(&mut self) -> Option<ClipboardItem> {
        let offer = self.current_offer.as_ref()?;
        if let Some(cached) = self.cached_read.clone() {
            return Some(cached);
        }

        if offer.has_mime_type(&self.self_mime) {
            return self.contents.clone();
        }

        let item = offer
            .read_text(&self.connection)
            .or_else(|| offer.read_image(&self.connection))?;

        self.cached_read = Some(item.clone());
        Some(item)
    }

    pub fn read_primary(&mut self) -> Option<ClipboardItem> {
        let offer = self.current_primary_offer.as_ref()?;
        if let Some(cached) = self.cached_primary_read.clone() {
            return Some(cached);
        }

        if offer.has_mime_type(&self.self_mime) {
            return self.primary_contents.clone();
        }

        let item = offer
            .read_text(&self.connection)
            .or_else(|| offer.read_image(&self.connection))?;

        self.cached_primary_read = Some(item.clone());
        Some(item)
    }

    pub fn send_bytes(&self, fd: OwnedFd, bytes: Vec<u8>) {
        send_bytes_on_loop(&self.loop_handle, fd, bytes);
    }
}

fn set_fd_nonblocking(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if flags & libc::O_NONBLOCK == 0 {
        let res = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if res < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn send_bytes_on_loop(loop_handle: &LoopHandle<'static, ()>, fd: OwnedFd, bytes: Vec<u8>) {
    if bytes.is_empty() {
        return;
    }

    if let Err(err) = set_fd_nonblocking(fd.as_raw_fd()) {
        log::error!("failed to set O_NONBLOCK on clipboard pipe: {err:?}");
        return;
    }

    let mut written = 0;
    if let Err(err) = loop_handle.insert_source(
        calloop::generic::Generic::new(
            File::from(fd),
            calloop::Interest::WRITE,
            calloop::Mode::Level,
        ),
        move |_, file, _| {
            let file = unsafe { file.get_mut() };
            loop {
                match file.write(&bytes[written..]) {
                    Ok(0) => break Ok(PostAction::Remove),
                    Ok(n) => {
                        written += n;
                        if written >= bytes.len() {
                            break Ok(PostAction::Remove);
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        break Ok(PostAction::Continue);
                    }
                    Err(err) => {
                        log::warn!("error writing clipboard pipe: {err:?}");
                        break Ok(PostAction::Remove);
                    }
                }
            }
        },
    ) {
        log::error!("failed to register clipboard write source: {err:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::platform::{MAX_CLIPBOARD_BYTES, read_fd_with_timeout_and_limit};
    use calloop::EventLoop;
    use std::io::Read as _;
    use std::os::fd::{FromRawFd, IntoRawFd};
    use std::time::Duration;

    #[derive(Clone)]
    struct DummyOffer;

    impl ReceiveData for DummyOffer {
        fn receive_data(&self, _mime_type: String, _fd: BorrowedFd<'_>) {}
    }

    #[test]
    fn allowed_text_mime_types_includes_text_plain_and_prefers_utf8() {
        assert!(ALLOWED_TEXT_MIME_TYPES.contains(&"text/plain"));

        let mut offer = DataOffer::new(DummyOffer);
        offer.add_mime_type("text/plain".to_string());
        assert_eq!(offer.preferred_text_mime_type(), Some("text/plain"));

        offer.add_mime_type("text/plain;charset=utf-8".to_string());
        assert_eq!(
            offer.preferred_text_mime_type(),
            Some("text/plain;charset=utf-8")
        );
    }

    #[test]
    fn send_bytes_sets_nonblocking_and_writes_large_payload_without_blocking() {
        let mut event_loop = EventLoop::<()>::try_new().unwrap();
        let pipe = Pipe::new().unwrap();
        let write_fd = unsafe { OwnedFd::from_raw_fd(pipe.write.into_raw_fd()) };
        let read_fd = pipe.read;

        // >256 KiB exceeds the Linux 64 KiB pipe buffer, so a blocking write would deadlock
        // the event-loop thread if O_NONBLOCK were not set.
        let payload = vec![b'x'; 512 * 1024];
        send_bytes_on_loop(&event_loop.handle(), write_fd, payload.clone());

        // First dispatch must return promptly on EWOULDBLOCK while the reader hasn't drained yet.
        event_loop
            .dispatch(Some(Duration::from_millis(20)), &mut ())
            .unwrap();

        let signal = event_loop.get_signal();
        let reader_thread = std::thread::spawn(move || {
            let mut read_file = unsafe { File::from_raw_fd(read_fd.into_raw_fd()) };
            let mut received = Vec::new();
            let mut buf = [0u8; 16 * 1024];
            loop {
                match read_file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        received.extend_from_slice(&buf[..n]);
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) => panic!("unexpected read error: {err:?}"),
                }
            }
            signal.stop();
            received
        });

        event_loop
            .run(Some(Duration::from_millis(10)), &mut (), |_| {})
            .unwrap();

        let received = reader_thread.join().unwrap();
        assert_eq!(received.len(), payload.len());
        assert_eq!(received, payload);
    }

    #[test]
    fn read_fd_caps_clipboard_payload_size() {
        assert!(MAX_CLIPBOARD_BYTES >= 16 * 1024 * 1024);

        let pipe = Pipe::new().unwrap();
        let payload = vec![b'y'; 32 * 1024];
        let writer = std::thread::spawn({
            let mut write = pipe.write;
            move || {
                let _ = write.write_all(&payload);
            }
        });

        let err = read_fd_with_timeout_and_limit(pipe.read, Duration::from_secs(1), 8 * 1024)
            .unwrap_err();
        writer.join().unwrap();
        assert!(
            err.to_string().contains("exceeded maximum size"),
            "unexpected error: {err}"
        );
    }
}
