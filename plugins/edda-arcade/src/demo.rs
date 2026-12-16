//! Built-in playable 60 FPS pixel-art retro space shooter (`EDDA STARFIGHTER`) rendered into
//! a 320x200 RGB24 framebuffer — zero ROMs needed to verify Kitty Graphics + Kitty KeyUp!

use crate::kitty::JoypadState;

pub const W: usize = 320;
pub const H: usize = 200;

struct Bullet {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    enemy: bool,
}

struct Enemy {
    x: f32,
    y: f32,
    vx: f32,
    hp: i32,
    kind: u8,
    fire_cd: u32,
}

struct Particle {
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    life: u8,
    color: [u8; 3],
}

pub struct ArcadeDemo {
    pub rgb: Vec<u8>,
    frame: u64,
    rng: u64,
    px: f32,
    py: f32,
    fire_cd: u32,
    invuln: u32,
    lives: u8,
    score: u32,
    hi_score: u32,
    wave: u32,
    game_over: bool,
    bullets: Vec<Bullet>,
    enemies: Vec<Enemy>,
    particles: Vec<Particle>,
    stars: Vec<(f32, f32, f32, u8)>,
}

impl ArcadeDemo {
    pub fn new() -> Self {
        let mut s = Self {
            rgb: vec![0; W * H * 3],
            frame: 0,
            rng: 0xEDDA_1990_C0DE,
            px: 44.0,
            py: (H / 2) as f32,
            fire_cd: 0,
            invuln: 0,
            lives: 3,
            score: 0,
            hi_score: 0,
            wave: 1,
            game_over: false,
            bullets: Vec::new(),
            enemies: Vec::new(),
            particles: Vec::new(),
            stars: Vec::new(),
        };
        for _ in 0..72 {
            let x = s.rand_f32() * W as f32;
            let y = 14.0 + s.rand_f32() * (H as f32 - 16.0);
            let spd = 0.6 + s.rand_f32() * 2.4;
            let br = (80.0 + spd * 65.0).min(240.0) as u8;
            s.stars.push((x, y, spd, br));
        }
        s.spawn_wave();
        s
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

    fn reset(&mut self) {
        self.px = 44.0;
        self.py = (H / 2) as f32;
        self.lives = 3;
        self.score = 0;
        self.wave = 1;
        self.invuln = 60;
        self.game_over = false;
        self.bullets.clear();
        self.enemies.clear();
        self.particles.clear();
        self.spawn_wave();
    }

    fn spawn_wave(&mut self) {
        let count = (5 + self.wave * 2).min(16);
        for i in 0..count {
            let kind = ((i + self.wave) % 3) as u8;
            let x = W as f32 + 20.0 + (i as f32) * 26.0;
            let y = 26.0 + self.rand_f32() * (H as f32 - 48.0);
            let vx = -(1.1 + 0.15 * self.wave as f32 + (kind as f32) * 0.25);
            let hp = if kind == 2 { 3 } else { 1 };
            let fire_cd = 45 + (self.rand_u32() % 90);
            self.enemies.push(Enemy {
                x,
                y,
                vx,
                hp,
                kind,
                fire_cd,
            });
        }
    }

    fn boom(&mut self, x: f32, y: f32, color: [u8; 3], n: usize) {
        for _ in 0..n {
            let a = self.rand_f32() * std::f32::consts::TAU;
            let spd = 0.6 + self.rand_f32() * 3.0;
            let life = 16 + (self.rand_u32() % 18) as u8;
            self.particles.push(Particle {
                x,
                y,
                vx: a.cos() * spd,
                vy: a.sin() * spd,
                life,
                color,
            });
        }
    }

    pub fn tick(&mut self, pad: &JoypadState) {
        self.frame += 1;
        for (x, _, spd, _) in &mut self.stars {
            *x -= *spd;
            if *x < 0.0 {
                *x += W as f32;
            }
        }

        if self.game_over {
            if pad.start || pad.btn_b || pad.space {
                self.reset();
            }
            self.render();
            return;
        }

        let speed = 2.8;
        let mut dx = 0.0f32;
        let mut dy = 0.0f32;
        if pad.left {
            dx -= 1.0;
        }
        if pad.right {
            dx += 1.0;
        }
        if pad.up {
            dy -= 1.0;
        }
        if pad.down {
            dy += 1.0;
        }
        if dx != 0.0 && dy != 0.0 {
            dx *= 0.707;
            dy *= 0.707;
        }
        self.px = (self.px + dx * speed).clamp(14.0, (W - 24) as f32);
        self.py = (self.py + dy * speed).clamp(22.0, (H - 14) as f32);

        if self.invuln > 0 {
            self.invuln -= 1;
        }
        if self.fire_cd > 0 {
            self.fire_cd -= 1;
        }
        if (pad.btn_b || pad.btn_a || pad.space) && self.fire_cd == 0 {
            self.bullets.push(Bullet {
                x: self.px + 10.0,
                y: self.py - 3.0,
                vx: 6.8,
                vy: 0.0,
                enemy: false,
            });
            self.bullets.push(Bullet {
                x: self.px + 10.0,
                y: self.py + 3.0,
                vx: 6.8,
                vy: 0.0,
                enemy: false,
            });
            self.fire_cd = 7;
        }

        for b in &mut self.bullets {
            b.x += b.vx;
            b.y += b.vy;
        }
        self.bullets
            .retain(|b| b.x > -8.0 && b.x < (W + 8) as f32 && b.y > 12.0 && b.y < (H + 8) as f32);

        let mut new_enemy_bullets = Vec::new();
        for i in 0..self.enemies.len() {
            let e = &mut self.enemies[i];
            e.x += e.vx;
            if e.kind == 1 {
                e.y = (e.y + ((self.frame as f32 * 0.08 + e.x * 0.04).sin() * 1.1))
                    .clamp(22.0, (H - 16) as f32);
            }
            if e.x < -16.0 {
                e.x = W as f32 + 16.0;
            }
            if e.fire_cd > 0 {
                e.fire_cd -= 1;
            } else if e.x < (W - 12) as f32 && e.x > self.px + 20.0 {
                new_enemy_bullets.push(Bullet {
                    x: e.x - 6.0,
                    y: e.y,
                    vx: -3.2,
                    vy: 0.0,
                    enemy: true,
                });
                let next_cd = 70 + (self.rand_u32() % 70);
                self.enemies[i].fire_cd = next_cd;
            }
        }
        self.bullets.extend(new_enemy_bullets);

        // Collisions: player bullets vs enemies
        let mut hits = Vec::new();
        let mut b_idx = 0;
        while b_idx < self.bullets.len() {
            if self.bullets[b_idx].enemy {
                b_idx += 1;
                continue;
            }
            let (bx, by) = (self.bullets[b_idx].x, self.bullets[b_idx].y);
            let mut hit = false;
            for e in &mut self.enemies {
                if (bx - e.x).abs() < 9.0 && (by - e.y).abs() < 9.0 {
                    e.hp -= 1;
                    hit = true;
                    if e.hp <= 0 {
                        hits.push((e.x, e.y, e.kind));
                        self.score += if e.kind == 2 { 300 } else { 100 };
                        self.hi_score = self.hi_score.max(self.score);
                    }
                    break;
                }
            }
            if hit {
                self.bullets.swap_remove(b_idx);
            } else {
                b_idx += 1;
            }
        }
        self.enemies.retain(|e| e.hp > 0);
        for (x, y, kind) in hits {
            let col = match kind {
                0 => [255, 110, 140],
                1 => [120, 230, 255],
                _ => [255, 205, 80],
            };
            self.boom(x, y, col, 14);
        }

        // Collisions: enemy bullets or enemies vs player
        if self.invuln == 0 {
            let hit_b = self.bullets.iter().position(|b| {
                b.enemy && (b.x - self.px).abs() < 7.0 && (b.y - self.py).abs() < 6.0
            });
            let hit_e = self
                .enemies
                .iter()
                .any(|e| (e.x - self.px).abs() < 10.0 && (e.y - self.py).abs() < 9.0);
            if let Some(i) = hit_b {
                self.bullets.swap_remove(i);
            }
            if hit_b.is_some() || hit_e {
                self.boom(self.px, self.py, [255, 180, 70], 22);
                self.lives = self.lives.saturating_sub(1);
                if self.lives == 0 {
                    self.game_over = true;
                } else {
                    self.invuln = 90;
                }
            }
        }

        if self.enemies.is_empty() {
            self.wave += 1;
            self.spawn_wave();
        }

        for p in &mut self.particles {
            p.x += p.vx;
            p.y += p.vy;
            p.life = p.life.saturating_sub(1);
        }
        self.particles.retain(|p| p.life > 0);
        self.render();
    }

    fn px_set(&mut self, x: i32, y: i32, c: [u8; 3]) {
        if x >= 0 && y >= 0 && (x as usize) < W && (y as usize) < H {
            let off = (y as usize * W + x as usize) * 3;
            self.rgb[off] = c[0];
            self.rgb[off + 1] = c[1];
            self.rgb[off + 2] = c[2];
        }
    }

    fn rect(&mut self, x: i32, y: i32, w: i32, h: i32, c: [u8; 3]) {
        for dy in 0..h {
            for dx in 0..w {
                self.px_set(x + dx, y + dy, c);
            }
        }
    }

    fn render(&mut self) {
        // Deep arcade space background
        for px in self.rgb.as_chunks_mut::<3>().0 {
            px[0] = 14;
            px[1] = 17;
            px[2] = 28;
        }
        // Subtle CRT scanlines + stars
        for y in (14..H).step_by(2) {
            for x in 0..W {
                let o = (y * W + x) * 3;
                self.rgb[o] = 10;
                self.rgb[o + 1] = 13;
                self.rgb[o + 2] = 22;
            }
        }
        let stars: Vec<_> = self.stars.clone();
        for (x, y, _, br) in stars {
            self.px_set(x as i32, y as i32, [br, br, br.saturating_add(25)]);
        }

        // Top HUD bar
        self.rect(0, 0, W as i32, 13, [22, 27, 42]);
        self.rect(0, 13, W as i32, 1, [60, 120, 210]);
        let hud = format!(
            "SCORE {:06}  WAVE {}  LIVES {}  HI {:06}",
            self.score, self.wave, self.lives, self.hi_score
        );
        self.draw_text(6, 3, &hud, [180, 220, 255]);

        // Player starfighter
        if !self.game_over && (self.invuln == 0 || (self.frame / 4).is_multiple_of(2)) {
            let (x, y) = (self.px as i32, self.py as i32);
            let flame = if (self.frame / 2).is_multiple_of(2) {
                [255, 160, 40]
            } else {
                [255, 230, 110]
            };
            self.rect(x - 10, y - 1, 4, 3, flame);
            self.rect(x - 6, y - 5, 6, 11, [75, 145, 255]);
            self.rect(x - 4, y - 3, 10, 7, [215, 235, 255]);
            self.rect(x + 4, y - 1, 6, 3, [120, 240, 255]);
            self.rect(x - 2, y - 2, 4, 4, [45, 220, 255]);
        }

        // Enemies
        let enemies: Vec<(i32, i32, u8)> = self
            .enemies
            .iter()
            .map(|e| (e.x as i32, e.y as i32, e.kind))
            .collect();
        for (x, y, kind) in enemies {
            match kind {
                0 => {
                    self.rect(x - 6, y - 4, 12, 9, [245, 85, 125]);
                    self.rect(x - 3, y - 2, 4, 4, [255, 220, 120]);
                }
                1 => {
                    self.rect(x - 5, y - 6, 10, 12, [70, 215, 240]);
                    self.rect(x - 7, y - 2, 14, 4, [180, 250, 255]);
                }
                _ => {
                    self.rect(x - 8, y - 7, 16, 14, [245, 175, 55]);
                    self.rect(x - 4, y - 4, 8, 8, [255, 90, 75]);
                }
            }
        }

        // Bullets
        let bullets: Vec<(i32, i32, bool)> = self
            .bullets
            .iter()
            .map(|b| (b.x as i32, b.y as i32, b.enemy))
            .collect();
        for (x, y, enemy) in bullets {
            let col = if enemy {
                [255, 95, 110]
            } else {
                [120, 255, 185]
            };
            self.rect(x - 2, y - 1, 5, 2, col);
        }

        // Particles
        let parts: Vec<(i32, i32, [u8; 3])> = self
            .particles
            .iter()
            .map(|p| (p.x as i32, p.y as i32, p.color))
            .collect();
        for (x, y, c) in parts {
            self.rect(x, y, 2, 2, c);
        }

        if self.game_over {
            self.rect(78, 76, 164, 46, [18, 22, 36]);
            self.draw_text(118, 86, "GAME OVER", [255, 100, 120]);
            self.draw_text(92, 102, "ENTER OR SPACE TO RETRY", [210, 225, 245]);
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
        'C' => [
            0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'E' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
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
        'R' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001,
        ],
        'S' => [
            0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        'T' => [
            0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'V' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'W' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10101, 0b11011, 0b10001,
        ],
        'Y' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        _ => [0; 7],
    }
}
