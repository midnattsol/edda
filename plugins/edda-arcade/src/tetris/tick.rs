use super::*;

impl TetrisGame {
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
}
