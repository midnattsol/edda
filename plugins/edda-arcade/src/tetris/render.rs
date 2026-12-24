use super::*;

impl TetrisGame {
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

    pub(super) fn render(&mut self) {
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
