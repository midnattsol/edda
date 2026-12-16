//! Built-in playable 60 FPS pixel-art Tetris (`EDDA TETRIS`) rendered into a 320x200 RGB24
//! framebuffer over Kitty Graphics Protocol + Kitty Keyboard Protocol.

use crate::kitty::JoypadState;

pub const W: usize = 320;
pub const H: usize = 200;

const COLS: usize = 10;
const ROWS: usize = 20;
const CELL: i32 = 9;
const BOARD_X: i32 = 115;
const BOARD_Y: i32 = 10;

const DAS_DELAY: u32 = 10;
const ARR_PERIOD: u32 = 3;
const LOCK_DELAY: u32 = 30;
const MAX_LOCK_RESETS: u8 = 15;
const CLEAR_FLASH_FRAMES: u32 = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum PieceKind {
    I = 0,
    O = 1,
    T = 2,
    S = 3,
    Z = 4,
    J = 5,
    L = 6,
}

const ALL_PIECES: [PieceKind; 7] = [
    PieceKind::I,
    PieceKind::O,
    PieceKind::T,
    PieceKind::S,
    PieceKind::Z,
    PieceKind::J,
    PieceKind::L,
];

impl PieceKind {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::I,
            1 => Self::O,
            2 => Self::T,
            3 => Self::S,
            4 => Self::Z,
            5 => Self::J,
            _ => Self::L,
        }
    }

    fn color(self) -> [u8; 3] {
        match self {
            Self::I => [45, 225, 245],
            Self::O => [250, 215, 55],
            Self::T => [185, 85, 245],
            Self::S => [75, 230, 120],
            Self::Z => [245, 75, 95],
            Self::J => [75, 130, 250],
            Self::L => [250, 145, 45],
        }
    }

    fn cells(self, rot: u8) -> [(i32, i32); 4] {
        match (self, rot & 3) {
            (Self::I, 0) => [(0, 1), (1, 1), (2, 1), (3, 1)],
            (Self::I, 1) => [(2, 0), (2, 1), (2, 2), (2, 3)],
            (Self::I, 2) => [(0, 2), (1, 2), (2, 2), (3, 2)],
            (Self::I, _) => [(1, 0), (1, 1), (1, 2), (1, 3)],

            (Self::O, _) => [(1, 0), (2, 0), (1, 1), (2, 1)],

            (Self::T, 0) => [(1, 0), (0, 1), (1, 1), (2, 1)],
            (Self::T, 1) => [(1, 0), (1, 1), (2, 1), (1, 2)],
            (Self::T, 2) => [(0, 1), (1, 1), (2, 1), (1, 2)],
            (Self::T, _) => [(1, 0), (0, 1), (1, 1), (1, 2)],

            (Self::S, 0) => [(1, 0), (2, 0), (0, 1), (1, 1)],
            (Self::S, 1) => [(1, 0), (1, 1), (2, 1), (2, 2)],
            (Self::S, 2) => [(1, 1), (2, 1), (0, 2), (1, 2)],
            (Self::S, _) => [(0, 0), (0, 1), (1, 1), (1, 2)],

            (Self::Z, 0) => [(0, 0), (1, 0), (1, 1), (2, 1)],
            (Self::Z, 1) => [(2, 0), (1, 1), (2, 1), (1, 2)],
            (Self::Z, 2) => [(0, 1), (1, 1), (1, 2), (2, 2)],
            (Self::Z, _) => [(1, 0), (0, 1), (1, 1), (0, 2)],

            (Self::J, 0) => [(0, 0), (0, 1), (1, 1), (2, 1)],
            (Self::J, 1) => [(1, 0), (2, 0), (1, 1), (1, 2)],
            (Self::J, 2) => [(0, 1), (1, 1), (2, 1), (2, 2)],
            (Self::J, _) => [(1, 0), (1, 1), (0, 2), (1, 2)],

            (Self::L, 0) => [(2, 0), (0, 1), (1, 1), (2, 1)],
            (Self::L, 1) => [(1, 0), (1, 1), (1, 2), (2, 2)],
            (Self::L, 2) => [(0, 1), (1, 1), (2, 1), (0, 2)],
            (Self::L, _) => [(0, 0), (1, 0), (1, 1), (1, 2)],
        }
    }
}

struct Particle {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    life: u8,
    color: [u8; 3],
}

#[derive(Default)]
struct PrevInput {
    up: bool,
    btn_a: bool,
    btn_b: bool,
    space: bool,
    hold: bool,
    start: bool,
}

pub struct TetrisGame {
    pub rgb: Vec<u8>,
    frame: u64,
    rng: u64,
    board: [[u8; COLS]; ROWS], // 0 = empty, 1..=7 = PieceKind + 1
    active: PieceKind,
    rot: u8,
    px: i32,
    py: i32,
    hold: Option<PieceKind>,
    hold_used: bool,
    queue: Vec<PieceKind>,
    gravity_timer: u32,
    soft_drop_timer: u32,
    lock_timer: u32,
    lock_resets: u8,
    das_dir: i8,
    das_timer: u32,
    clearing_rows: Vec<usize>,
    clear_timer: u32,
    score: u32,
    hi_score: u32,
    lines: u32,
    level: u32,
    combo: i32,
    banner: Option<(&'static str, u32)>,
    paused: bool,
    game_over: bool,
    prev: PrevInput,
    particles: Vec<Particle>,
}

impl TetrisGame {
    pub fn new() -> Self {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0xEDDA_7E72_1500, |d| d.as_nanos() as u64 ^ 0xEDDA_7E72_1500);
        let mut game = Self {
            rgb: vec![0; W * H * 3],
            frame: 0,
            rng: seed | 1,
            board: [[0; COLS]; ROWS],
            active: PieceKind::T,
            rot: 0,
            px: 3,
            py: 0,
            hold: None,
            hold_used: false,
            queue: Vec::with_capacity(14),
            gravity_timer: 0,
            soft_drop_timer: 0,
            lock_timer: 0,
            lock_resets: 0,
            das_dir: 0,
            das_timer: 0,
            clearing_rows: Vec::new(),
            clear_timer: 0,
            score: 0,
            hi_score: 0,
            lines: 0,
            level: 1,
            combo: -1,
            banner: None,
            paused: false,
            game_over: false,
            prev: PrevInput::default(),
            particles: Vec::new(),
        };
        game.refill_queue();
        game.spawn_next();
        game
    }

    fn rand_u32(&mut self) -> u32 {
        self.rng = self
            .rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.rng >> 32) as u32
    }

    fn rand_f32(&mut self) -> f32 {
        (self.rand_u32() as f32) / (u32::MAX as f32)
    }

    fn refill_queue(&mut self) {
        while self.queue.len() < 7 {
            let mut bag = ALL_PIECES;
            for i in (1..bag.len()).rev() {
                let j = (self.rand_u32() as usize) % (i + 1);
                bag.swap(i, j);
            }
            self.queue.extend_from_slice(&bag);
        }
    }

    fn reset(&mut self) {
        self.board = [[0; COLS]; ROWS];
        self.hold = None;
        self.hold_used = false;
        self.queue.clear();
        self.gravity_timer = 0;
        self.soft_drop_timer = 0;
        self.lock_timer = 0;
        self.lock_resets = 0;
        self.das_dir = 0;
        self.das_timer = 0;
        self.clearing_rows.clear();
        self.clear_timer = 0;
        self.score = 0;
        self.lines = 0;
        self.level = 1;
        self.combo = -1;
        self.banner = None;
        self.paused = false;
        self.game_over = false;
        self.particles.clear();
        self.refill_queue();
        self.spawn_next();
    }

    fn spawn_piece(&mut self, kind: PieceKind) {
        self.active = kind;
        self.rot = 0;
        self.px = 3;
        self.py = 0;
        self.gravity_timer = 0;
        self.lock_timer = 0;
        self.lock_resets = 0;
        if !self.fits(self.active, self.rot, self.px, self.py) {
            self.game_over = true;
            self.hi_score = self.hi_score.max(self.score);
        }
    }

    fn spawn_next(&mut self) {
        self.refill_queue();
        let next = self.queue.remove(0);
        self.hold_used = false;
        self.spawn_piece(next);
    }

    fn fits(&self, kind: PieceKind, rot: u8, px: i32, py: i32) -> bool {
        for (dx, dy) in kind.cells(rot) {
            let x = px + dx;
            let y = py + dy;
            if x < 0 || x >= COLS as i32 || y >= ROWS as i32 {
                return false;
            }
            if y >= 0 && self.board[y as usize][x as usize] != 0 {
                return false;
            }
        }
        true
    }

    fn gravity_frames(&self) -> u32 {
        match self.level {
            1 => 48,
            2 => 42,
            3 => 36,
            4 => 30,
            5 => 25,
            6 => 20,
            7 => 16,
            8 => 13,
            9 => 10,
            10 => 8,
            11 => 7,
            12 => 6,
            13 => 5,
            14 => 4,
            15 => 3,
            _ => 2,
        }
    }

    fn try_move(&mut self, dx: i32, dy: i32) -> bool {
        if self.fits(self.active, self.rot, self.px + dx, self.py + dy) {
            self.px += dx;
            self.py += dy;
            if dy == 0 && self.lock_timer > 0 && self.lock_resets < MAX_LOCK_RESETS {
                self.lock_timer = 0;
                self.lock_resets += 1;
            }
            true
        } else {
            false
        }
    }

    fn try_rotate(&mut self, dir: i8) -> bool {
        if self.active == PieceKind::O {
            return false;
        }
        let new_rot = (self.rot as i8 + dir).rem_euclid(4) as u8;
        let kicks: &[(i32, i32)] = if self.active == PieceKind::I {
            &[(0, 0), (-1, 0), (1, 0), (-2, 0), (2, 0), (0, -1), (0, 1)]
        } else {
            &[(0, 0), (-1, 0), (1, 0), (0, -1), (-1, -1), (1, -1), (0, 1)]
        };
        for &(kx, ky) in kicks {
            if self.fits(self.active, new_rot, self.px + kx, self.py + ky) {
                self.rot = new_rot;
                self.px += kx;
                self.py += ky;
                if self.lock_timer > 0 && self.lock_resets < MAX_LOCK_RESETS {
                    self.lock_timer = 0;
                    self.lock_resets += 1;
                }
                return true;
            }
        }
        false
    }

    fn ghost_y(&self) -> i32 {
        let mut gy = self.py;
        while self.fits(self.active, self.rot, self.px, gy + 1) {
            gy += 1;
        }
        gy
    }

    fn hard_drop(&mut self) {
        let mut dropped = 0u32;
        while self.fits(self.active, self.rot, self.px, self.py + 1) {
            self.py += 1;
            dropped += 1;
        }
        self.score += dropped * 2;
        self.hi_score = self.hi_score.max(self.score);
        self.lock_active();
    }

    fn do_hold(&mut self) {
        if self.hold_used {
            return;
        }
        self.hold_used = true;
        let cur = self.active;
        if let Some(prev_hold) = self.hold.replace(cur) {
            self.spawn_piece(prev_hold);
        } else {
            self.refill_queue();
            let next = self.queue.remove(0);
            self.spawn_piece(next);
        }
    }

    fn lock_active(&mut self) {
        let val = (self.active as u8) + 1;
        let mut topped_out = false;
        for (dx, dy) in self.active.cells(self.rot) {
            let x = self.px + dx;
            let y = self.py + dy;
            if y < 0 {
                topped_out = true;
            } else if (0..COLS as i32).contains(&x) && (0..ROWS as i32).contains(&y) {
                self.board[y as usize][x as usize] = val;
            }
        }
        if topped_out {
            self.game_over = true;
            self.hi_score = self.hi_score.max(self.score);
            return;
        }

        // Check completed lines
        self.clearing_rows.clear();
        for r in 0..ROWS {
            if self.board[r].iter().all(|&c| c != 0) {
                self.clearing_rows.push(r);
            }
        }

        if !self.clearing_rows.is_empty() {
            let rows_to_spark = self.clearing_rows.clone();
            for r in rows_to_spark {
                for c in 0..COLS {
                    let kind = PieceKind::from_u8(self.board[r][c].saturating_sub(1));
                    let col = kind.color();
                    let cx = (BOARD_X + (c as i32) * CELL + CELL / 2) as f32;
                    let cy = (BOARD_Y + (r as i32) * CELL + CELL / 2) as f32;
                    for _ in 0..2 {
                        let vx = (self.rand_f32() - 0.5) * 3.0;
                        let vy = -0.5 - self.rand_f32() * 2.0;
                        let life = 16 + (self.rand_u32() % 14) as u8;
                        self.particles.push(Particle {
                            x: cx,
                            y: cy,
                            vx,
                            vy,
                            life,
                            color: col,
                        });
                    }
                }
            }
            self.clear_timer = CLEAR_FLASH_FRAMES;
        } else {
            self.combo = -1;
            self.spawn_next();
        }
    }

    fn finish_clear(&mut self) {
        let count = self.clearing_rows.len() as u32;
        if count == 0 {
            return;
        }
        let mut new_board = [[0u8; COLS]; ROWS];
        let mut dst = ROWS;
        for r in (0..ROWS).rev() {
            if !self.clearing_rows.contains(&r) {
                dst -= 1;
                new_board[dst] = self.board[r];
            }
        }
        self.board = new_board;
        self.clearing_rows.clear();

        self.combo += 1;
        let base = match count {
            1 => 100,
            2 => 300,
            3 => 500,
            _ => 800,
        };
        let combo_bonus = if self.combo > 0 {
            (self.combo as u32) * 50 * self.level
        } else {
            0
        };
        self.score += base * self.level + combo_bonus;
        self.hi_score = self.hi_score.max(self.score);
        self.lines += count;
        self.level = 1 + (self.lines / 10);

        self.banner = match count {
            4 => Some(("TETRIS!", 48)),
            3 => Some(("TRIPLE!", 36)),
            2 => Some(("DOUBLE!", 30)),
            _ if self.combo >= 2 => Some(("COMBO!", 30)),
            _ => None,
        };

        self.spawn_next();
    }

    pub fn tick(&mut self, pad: &JoypadState) {
        self.frame += 1;

        let hold_btn = pad.btn_y || pad.select;
        let up_edge = pad.up && !self.prev.up;
        let a_edge = pad.btn_a && !self.prev.btn_a;
        let b_edge = pad.btn_b && !self.prev.btn_b;
        let space_edge = pad.space && !self.prev.space;
        let hold_edge = hold_btn && !self.prev.hold;
        let start_edge = pad.start && !self.prev.start;

        self.prev = PrevInput {
            up: pad.up,
            btn_a: pad.btn_a,
            btn_b: pad.btn_b,
            space: pad.space,
            hold: hold_btn,
            start: pad.start,
        };

        // Update particles
        for p in &mut self.particles {
            p.x += p.vx;
            p.y += p.vy;
            p.vy += 0.12;
            p.life = p.life.saturating_sub(1);
        }
        self.particles.retain(|p| p.life > 0);

        if let Some((_, ref mut ttl)) = self.banner {
            if *ttl <= 1 {
                self.banner = None;
            } else {
                *ttl -= 1;
            }
        }

        if self.game_over {
            if start_edge || space_edge {
                self.reset();
            }
            self.render();
            return;
        }

        if start_edge {
            self.paused = !self.paused;
        }
        if self.paused {
            self.render();
            return;
        }

        if self.clear_timer > 0 {
            self.clear_timer -= 1;
            if self.clear_timer == 0 {
                self.finish_clear();
            }
            self.render();
            return;
        }

        // Hold piece
        if hold_edge {
            self.do_hold();
            if self.game_over {
                self.render();
                return;
            }
        }

        // Horizontal movement with DAS/ARR
        let dir: i8 = match (pad.left, pad.right) {
            (true, false) => -1,
            (false, true) => 1,
            _ => 0,
        };
        if dir == 0 {
            self.das_dir = 0;
            self.das_timer = 0;
        } else if dir != self.das_dir {
            self.das_dir = dir;
            self.das_timer = 0;
            self.try_move(i32::from(dir), 0);
        } else {
            self.das_timer += 1;
            if self.das_timer >= DAS_DELAY
                && (self.das_timer - DAS_DELAY).is_multiple_of(ARR_PERIOD)
            {
                self.try_move(i32::from(dir), 0);
            }
        }

        // Rotations
        if up_edge || a_edge {
            self.try_rotate(1);
        }
        if b_edge {
            self.try_rotate(-1);
        }

        // Hard drop
        if space_edge {
            self.hard_drop();
            self.render();
            return;
        }

        // Soft drop & gravity
        let grounded = !self.fits(self.active, self.rot, self.px, self.py + 1);
        if grounded {
            self.lock_timer += 1;
            let limit = if pad.down { LOCK_DELAY / 3 } else { LOCK_DELAY };
            if self.lock_timer >= limit {
                self.lock_active();
            }
        } else {
            self.lock_timer = 0;
            if pad.down {
                self.soft_drop_timer += 1;
                if self.soft_drop_timer >= 2 {
                    self.soft_drop_timer = 0;
                    if self.try_move(0, 1) {
                        self.score += 1;
                        self.hi_score = self.hi_score.max(self.score);
                        self.gravity_timer = 0;
                    }
                }
            } else {
                self.soft_drop_timer = 0;
                self.gravity_timer += 1;
                if self.gravity_timer >= self.gravity_frames() {
                    self.gravity_timer = 0;
                    self.try_move(0, 1);
                }
            }
        }

        self.render();
    }

    fn px_set(&mut self, x: i32, y: i32, c: [u8; 3]) {
        if x < 0 || y < 0 || x >= W as i32 || y >= H as i32 {
            return;
        }
        let i = (y as usize * W + x as usize) * 3;
        self.rgb[i] = c[0];
        self.rgb[i + 1] = c[1];
        self.rgb[i + 2] = c[2];
    }

    fn rect(&mut self, x: i32, y: i32, w: i32, h: i32, c: [u8; 3]) {
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = (x + w).min(W as i32);
        let y1 = (y + h).min(H as i32);
        for py in y0..y1 {
            let row = py as usize * W;
            for px in x0..x1 {
                let i = (row + px as usize) * 3;
                self.rgb[i] = c[0];
                self.rgb[i + 1] = c[1];
                self.rgb[i + 2] = c[2];
            }
        }
    }

    fn box_frame(&mut self, x: i32, y: i32, w: i32, h: i32, bg: [u8; 3], border: [u8; 3]) {
        self.rect(x, y, w, h, bg);
        self.rect(x, y, w, 1, border);
        self.rect(x, y + h - 1, w, 1, border);
        self.rect(x, y, 1, h, border);
        self.rect(x + w - 1, y, 1, h, border);
    }

    fn draw_block(&mut self, x: i32, y: i32, size: i32, c: [u8; 3]) {
        let light = [
            c[0].saturating_add(55),
            c[1].saturating_add(55),
            c[2].saturating_add(55),
        ];
        let dark = [c[0] / 2, c[1] / 2, c[2] / 2];
        self.rect(x, y, size, size, c);
        // Top/left highlight
        self.rect(x, y, size, 1, light);
        self.rect(x, y, 1, size, light);
        // Bottom/right shadow
        self.rect(x, y + size - 1, size, 1, dark);
        self.rect(x + size - 1, y, 1, size, dark);
        // Inner specular pixel
        if size >= 6 {
            self.px_set(x + 2, y + 2, [255, 255, 255]);
        }
    }

    fn draw_ghost_block(&mut self, x: i32, y: i32, size: i32, c: [u8; 3]) {
        let dim = [c[0] / 3 + 15, c[1] / 3 + 15, c[2] / 3 + 15];
        self.rect(x, y, size, 1, dim);
        self.rect(x, y + size - 1, size, 1, dim);
        self.rect(x, y, 1, size, dim);
        self.rect(x + size - 1, y, 1, size, dim);
    }

    fn draw_mini_piece(&mut self, kind: PieceKind, cx: i32, cy: i32, dimmed: bool) {
        let size = 6;
        let cells = kind.cells(0);
        let min_x = cells.iter().map(|c| c.0).min().unwrap_or(0);
        let max_x = cells.iter().map(|c| c.0).max().unwrap_or(0);
        let min_y = cells.iter().map(|c| c.1).min().unwrap_or(0);
        let max_y = cells.iter().map(|c| c.1).max().unwrap_or(0);
        let pw = (max_x - min_x + 1) * size;
        let ph = (max_y - min_y + 1) * size;
        let ox = cx - pw / 2;
        let oy = cy - ph / 2;
        let mut color = kind.color();
        if dimmed {
            color = [color[0] / 3 + 25, color[1] / 3 + 25, color[2] / 3 + 25];
        }
        for (dx, dy) in cells {
            self.draw_block(
                ox + (dx - min_x) * size,
                oy + (dy - min_y) * size,
                size,
                color,
            );
        }
    }

    fn render(&mut self) {
        // Subtle dark slate background with vertical gradient
        for y in 0..H {
            let t = (y * 16 / H) as u8;
            let row = y * W;
            for x in 0..W {
                let i = (row + x) * 3;
                self.rgb[i] = 10 + t / 3;
                self.rgb[i + 1] = 13 + t / 2;
                self.rgb[i + 2] = 24 + t;
            }
        }

        // Playfield frame
        let bw = COLS as i32 * CELL;
        let bh = ROWS as i32 * CELL;
        self.box_frame(
            BOARD_X - 2,
            BOARD_Y - 2,
            bw + 4,
            bh + 4,
            [14, 18, 30],
            [70, 130, 220],
        );

        // Subtle grid lines inside playfield
        for r in 0..ROWS {
            for c in 0..COLS {
                let x = BOARD_X + c as i32 * CELL;
                let y = BOARD_Y + r as i32 * CELL;
                self.px_set(x, y, [26, 34, 54]);
            }
        }

        // Locked board blocks
        for r in 0..ROWS {
            let flashing = self.clear_timer > 0 && self.clearing_rows.contains(&r);
            for c in 0..COLS {
                let v = self.board[r][c];
                if v != 0 {
                    let x = BOARD_X + c as i32 * CELL;
                    let y = BOARD_Y + r as i32 * CELL;
                    let col = if flashing {
                        if (self.clear_timer / 2).is_multiple_of(2) {
                            [255, 255, 255]
                        } else {
                            [130, 225, 255]
                        }
                    } else {
                        PieceKind::from_u8(v - 1).color()
                    };
                    self.draw_block(x, y, CELL, col);
                }
            }
        }

        // Ghost & active piece
        if self.clear_timer == 0 && !self.game_over {
            let gy = self.ghost_y();
            let col = self.active.color();
            for (dx, dy) in self.active.cells(self.rot) {
                let gx = self.px + dx;
                let gyy = gy + dy;
                if gyy >= 0 {
                    self.draw_ghost_block(BOARD_X + gx * CELL, BOARD_Y + gyy * CELL, CELL, col);
                }
            }
            for (dx, dy) in self.active.cells(self.rot) {
                let ax = self.px + dx;
                let ay = self.py + dy;
                if ay >= 0 {
                    self.draw_block(BOARD_X + ax * CELL, BOARD_Y + ay * CELL, CELL, col);
                }
            }
        }

        // Left panel: HOLD + stats
        self.draw_text(14, 12, "HOLD", [145, 200, 255]);
        self.box_frame(14, 22, 86, 36, [16, 20, 34], [55, 95, 165]);
        if let Some(h) = self.hold {
            self.draw_mini_piece(h, 57, 40, self.hold_used);
        }

        self.box_frame(14, 66, 86, 124, [16, 20, 34], [55, 95, 165]);
        self.draw_text(20, 72, "SCORE", [145, 200, 255]);
        let score_s = format!("{:07}", self.score);
        self.draw_text(20, 82, &score_s, [240, 245, 255]);

        self.draw_text(20, 98, "HI", [250, 205, 95]);
        let hi_s = format!("{:07}", self.hi_score);
        self.draw_text(20, 108, &hi_s, [255, 230, 150]);

        self.draw_text(20, 126, "LEVEL", [145, 200, 255]);
        let lvl_s = format!("{}", self.level);
        self.draw_text(20, 136, &lvl_s, [120, 240, 185]);

        self.draw_text(20, 154, "LINES", [145, 200, 255]);
        let lines_s = format!("{}", self.lines);
        self.draw_text(20, 164, &lines_s, [225, 235, 255]);

        // Right panel: NEXT queue + controls
        self.draw_text(220, 12, "NEXT", [145, 200, 255]);
        self.box_frame(220, 22, 86, 98, [16, 20, 34], [55, 95, 165]);
        for i in 0..3 {
            if let Some(&kind) = self.queue.get(i) {
                self.draw_mini_piece(kind, 263, 40 + (i as i32) * 30, false);
            }
        }

        self.box_frame(220, 126, 86, 64, [16, 20, 34], [45, 75, 130]);
        self.draw_text(226, 132, "UP/X  ROT", [165, 185, 220]);
        self.draw_text(226, 143, "Z     CCW", [165, 185, 220]);
        self.draw_text(226, 154, "SPC  DROP", [165, 185, 220]);
        self.draw_text(226, 165, "C    HOLD", [165, 185, 220]);
        self.draw_text(226, 176, "RET PAUSE", [165, 185, 220]);

        // Particles
        let parts: Vec<(i32, i32, [u8; 3])> = self
            .particles
            .iter()
            .map(|p| (p.x as i32, p.y as i32, p.color))
            .collect();
        for (x, y, c) in parts {
            self.rect(x, y, 2, 2, c);
        }

        // Line clear banner
        if let Some((msg, _)) = self.banner {
            let tw = msg.len() as i32 * 6;
            let bx = BOARD_X + (bw - tw) / 2;
            self.rect(bx - 4, BOARD_Y + 76, tw + 8, 15, [16, 22, 38]);
            self.draw_text(bx, BOARD_Y + 80, msg, [255, 230, 95]);
        }

        // Pause overlay
        if self.paused && !self.game_over {
            self.box_frame(
                BOARD_X + 4,
                BOARD_Y + 72,
                bw - 8,
                30,
                [16, 20, 36],
                [110, 180, 255],
            );
            self.draw_text(BOARD_X + 27, BOARD_Y + 80, "PAUSED", [220, 240, 255]);
            self.draw_text(BOARD_X + 10, BOARD_Y + 91, "ENTER RESUME", [150, 180, 220]);
        }

        // Game Over overlay
        if self.game_over {
            self.box_frame(78, 72, 164, 50, [18, 22, 38], [245, 85, 110]);
            self.draw_text(133, 82, "GAME OVER", [255, 100, 120]);
            self.draw_text(94, 98, "ENTER OR SPACE TO RETRY", [215, 230, 250]);
            let fin = format!("SCORE {:07}", self.score);
            self.draw_text(124, 110, &fin, [255, 225, 120]);
        }
    }

    fn draw_text(&mut self, mut x: i32, y: i32, text: &str, color: [u8; 3]) {
        for ch in text.chars() {
            let glyph = glyph_5x7(ch.to_ascii_uppercase());
            for (row, bits) in glyph.iter().enumerate() {
                for col in 0..5 {
                    if (bits >> (4 - col)) & 1 != 0 {
                        self.px_set(x + col, y + row as i32, color);
                    }
                }
            }
            x += 6;
        }
    }
}

fn glyph_5x7(c: char) -> [u8; 7] {
    match c {
        '0' => [
            0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110,
        ],
        '1' => [
            0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        '2' => [
            0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111,
        ],
        '3' => [
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        '4' => [
            0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
        ],
        '5' => [
            0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
        ],
        '6' => [
            0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        '7' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000,
        ],
        '8' => [
            0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
        ],
        '9' => [
            0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00010, 0b01100,
        ],
        'A' => [
            0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'B' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110,
        ],
        'C' => [
            0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'D' => [
            0b11100, 0b10010, 0b10001, 0b10001, 0b10001, 0b10010, 0b11100,
        ],
        'E' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
        ],
        'F' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'G' => [
            0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110,
        ],
        'H' => [
            0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'I' => [
            0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'J' => [
            0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100,
        ],
        'K' => [
            0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001,
        ],
        'L' => [
            0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
        ],
        'M' => [
            0b10001, 0b11011, 0b10101, 0b10001, 0b10001, 0b10001, 0b10001,
        ],
        'N' => [
            0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
        ],
        'O' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'P' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'Q' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101,
        ],
        'R' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001,
        ],
        'S' => [
            0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        'T' => [
            0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'U' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'V' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'W' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10101, 0b11011, 0b10001,
        ],
        'X' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001,
        ],
        'Y' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'Z' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111,
        ],
        '/' => [
            0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000,
        ],
        '!' => [
            0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00000, 0b00100,
        ],
        ':' => [
            0b00000, 0b00100, 0b00100, 0b00000, 0b00100, 0b00100, 0b00000,
        ],
        '-' => [
            0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000,
        ],
        _ => [0; 7],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hard_drop_locks_and_clears_completed_row() {
        let mut game = TetrisGame::new();
        // Fill bottom row except columns 3..=6
        for (c, cell) in game.board[ROWS - 1].iter_mut().enumerate() {
            if !(3..=6).contains(&c) {
                *cell = 1;
            }
        }
        game.spawn_piece(PieceKind::I);
        game.hard_drop();
        assert_eq!(game.clearing_rows, vec![ROWS - 1]);
        game.finish_clear();
        assert_eq!(game.lines, 1);
        assert!(game.board[ROWS - 1].iter().all(|&c| c == 0));
    }

    #[test]
    fn wall_kick_allows_rotation_against_left_wall() {
        let mut game = TetrisGame::new();
        game.spawn_piece(PieceKind::T);
        game.rot = 1; // vertical on cols 1..=2
        game.px = -1; // flush against left wall
        assert!(game.fits(game.active, game.rot, game.px, game.py));
        assert!(game.try_rotate(1));
        assert!(game.px >= 0);
    }
}
