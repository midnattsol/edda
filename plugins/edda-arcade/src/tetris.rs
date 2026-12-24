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
}

mod render;
mod tick;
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
