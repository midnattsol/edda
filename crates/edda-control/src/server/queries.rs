//! Wire operations whose scope spans one or more authorized window responses.
use super::*;
use crate::protocol::{
    CONTROL_EXEC_METADATA_KEY, PROJECTABLE, edda_manifest, validate_no_forged_approval,
};
use tieline::{ErrorCode, Request, Response};

impl ControlServer {
    pub fn manifest(&self, workspace: Option<String>) -> tieline::Manifest {
        let mut manifest = edda_manifest(workspace);
        manifest
            .set_capabilities(&self.shared.capabilities)
            .expect("Edda metadata is an object");
        manifest
    }
}

impl SharedControlServer {
    pub(super) fn handle_wire(
        &self,
        req: Request,
        pid: Option<u32>,
        events: &tieline::EventSender,
    ) -> Response {
        let (peer_pid, identity, origin) = resolve_control_peer(pid);
        let dispatch = |item: &Request| {
            let mut env =
                match tieline_to_control_envelope(item, peer_pid, identity.as_ref(), origin) {
                    Ok(env) => env,
                    Err(err) => return Response::err(ErrorCode::InvalidRequest, err),
                };
            env.metadata.fields = requested_fields(item).or(env.metadata.fields);
            let origin = if env.metadata.origin.as_deref() == Some("mcp") {
                edda_security_core::execution::ExecutionOrigin::McpStdio
            } else {
                origin
            };
            if origin == edda_security_core::execution::ExecutionOrigin::McpStdio
                && matches!(env.request, ControlRequest::Read { redact: false, .. })
            {
                return Response::err(ErrorCode::Denied, "MCP requires redaction");
            }
            let response = self.dispatch_with_streaming(
                env.request,
                peer_pid,
                identity.clone(),
                origin,
                env.metadata,
                events,
            );
            project(item, control_to_tieline_response(response, item.id))
        };
        if req.op != "batch" {
            return dispatch(&req);
        }
        if let Err(err) = validate_no_forged_approval("batch", &req.params) {
            return Response::err(ErrorCode::InvalidRequest, err);
        }
        // Explicit allowlist. Even legacy read-only entries such as notify can have effects.
        static READS: OnceLock<Vec<tieline::OpSpec>> = OnceLock::new();
        let allowed = READS.get_or_init(|| {
            edda_manifest(None)
                .ops
                .into_iter()
                .filter(|s| PROJECTABLE.contains(&s.op.as_str()))
                .collect()
        });
        let started = Instant::now();
        let timeout = req
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(CLIENT_TIMEOUT)
            .min(CLIENT_TIMEOUT);
        tieline::read_batch(&req, allowed, MAX_REQUEST_BYTES - 256, |mut item| {
            if events.is_cancelled() {
                return Response::err(ErrorCode::Cancelled, "batch cancelled");
            }
            if started.elapsed() >= timeout {
                return Response::err(ErrorCode::Timeout, "batch timed out");
            }
            if item.params.get(CONTROL_EXEC_METADATA_KEY).is_some() {
                return Response::err(
                    ErrorCode::InvalidRequest,
                    "batch items cannot override caller metadata",
                );
            }
            // Inherit caller context, never a sibling's targets or a supplied item identity.
            if let Some(meta) = req.params.get(CONTROL_EXEC_METADATA_KEY) {
                let mut inherited = json!({});
                for key in [
                    "origin",
                    "tool_name",
                    "provider",
                    "client_id",
                    "correlation_id",
                    "adapter_id",
                ] {
                    if let Some(value) = meta.get(key) {
                        inherited[key] = value.clone();
                    }
                }
                item.params[CONTROL_EXEC_METADATA_KEY] = inherited;
            }
            dispatch(&item)
        })
    }
}

fn project(req: &Request, mut response: Response) -> Response {
    if !response.ok || !PROJECTABLE.contains(&req.op.as_str()) || req.params.get("fields").is_none()
    {
        return response;
    }
    let Some(data) = response.data.as_mut() else {
        return response;
    };
    // Preserve the list envelope and private count. Cursor and truncation
    // are already available on the response frame before projection.
    let target = if req.op == "list" {
        &mut data["panes"]
    } else {
        data
    };
    match tieline::project_fields(target.take(), &req.params) {
        Ok(fields) => {
            *target = fields;
            response
        }
        Err(err) => err,
    }
}

fn requested_fields(item: &Request) -> Option<Vec<String>> {
    if !matches!(item.op.as_str(), "status" | "list") {
        return None;
    }
    item.params
        .get("fields")?
        .as_array()
        .filter(|a| (1..=64).contains(&a.len()))?
        .iter()
        .map(|f| f.as_str().map(str::to_owned))
        .collect()
}
