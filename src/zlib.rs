//! zlib's `compress2` in safe Rust, writing the bytes zlib 1.2.12 to 1.3.1 write: the
//! zlib stream of a whole input compressed in one call at levels 1 to 9, with the
//! default window (32 KiB), memory level (8) and strategy.
//!
//! The parsers (`deflate_fast` for levels 1 to 3, `deflate_slow` for 4 to 9), the hash
//! chains, the window and its sliding, the block flushing rules and the Huffman trees
//! follow zlib's `deflate.c` and `trees.c` step for step: any departure, even one that
//! only affects which of two equal matches is taken, changes the output.

// Derived from zlib's deflate.c and trees.c, translated to Rust and reduced to one-call
// compression: an altered version, not the original software. zlib's notice follows.
//
//   Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler
//
//   This software is provided 'as-is', without any express or implied
//   warranty.  In no event will the authors be held liable for any damages
//   arising from the use of this software.
//
//   Permission is granted to anyone to use this software for any purpose,
//   including commercial applications, and to alter it and redistribute it
//   freely, subject to the following restrictions:
//
//   1. The origin of this software must not be misrepresented; you must not
//      claim that you wrote the original software. If you use this software
//      in a product, an acknowledgment in the product documentation would be
//      appreciated but is not required.
//   2. Altered source versions must be plainly marked as such, and must not be
//      misrepresented as being the original software.
//   3. This notice may not be removed or altered from any source distribution.

const W_BITS: usize = 15;
const W_SIZE: usize = 1 << W_BITS;
const W_MASK: usize = W_SIZE - 1;
const WINDOW_SIZE: usize = 2 * W_SIZE;
const HASH_BITS: u32 = 15;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_MASK: u32 = (HASH_SIZE - 1) as u32;
const HASH_SHIFT: u32 = HASH_BITS.div_ceil(3);
const LIT_BUFSIZE: usize = 1 << 14;
const SYM_END: usize = (LIT_BUFSIZE - 1) * 3;

const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const MIN_LOOKAHEAD: usize = MAX_MATCH + MIN_MATCH + 1;
const MAX_DIST: usize = W_SIZE - MIN_LOOKAHEAD;
const WIN_INIT: usize = MAX_MATCH;
const TOO_FAR: usize = 4096;

const LENGTH_CODES: usize = 29;
const LITERALS: usize = 256;
const L_CODES: usize = LITERALS + 1 + LENGTH_CODES;
const D_CODES: usize = 30;
const BL_CODES: usize = 19;
const HEAP_SIZE: usize = 2 * L_CODES + 1;
const MAX_BITS: usize = 15;
const MAX_BL_BITS: usize = 7;
const END_BLOCK: usize = 256;
const REP_3_6: usize = 16;
const REPZ_3_10: usize = 17;
const REPZ_11_138: usize = 18;

const EXTRA_LBITS: [u8; LENGTH_CODES] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const EXTRA_DBITS: [u8; D_CODES] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const EXTRA_BLBITS: [u8; BL_CODES] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7];
const BL_ORDER: [usize; BL_CODES] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// good_length, max_lazy, nice_length, max_chain, and whether the level parses lazily.
const CONFIG: [(usize, usize, usize, usize, bool); 10] = [
    (0, 0, 0, 0, false),
    (4, 4, 8, 4, false),
    (4, 5, 16, 8, false),
    (4, 6, 32, 32, false),
    (4, 4, 16, 16, true),
    (8, 16, 32, 32, true),
    (8, 16, 128, 128, true),
    (8, 32, 128, 256, true),
    (32, 128, 258, 1024, true),
    (32, 258, 258, 4096, true),
];

/// The fixed tables `tr_static_init` computes.
struct Static {
    ltree_code: [u16; L_CODES + 2],
    ltree_len: [u16; L_CODES + 2],
    dtree_code: [u16; D_CODES],
    length_code: [u8; 256],
    dist_code: [u8; 512],
    base_length: [u16; LENGTH_CODES],
    base_dist: [u16; D_CODES],
}

fn bi_reverse(mut code: u32, len: usize) -> u16 {
    let mut res = 0u32;
    for _ in 0..len {
        res = (res << 1) | (code & 1);
        code >>= 1;
    }
    res as u16
}

fn gen_codes(code: &mut [u16], len: &[u16], max_code: usize, bl_count: &[u16; MAX_BITS + 1]) {
    let mut next_code = [0u16; MAX_BITS + 1];
    let mut c = 0u32;
    for bits in 1..=MAX_BITS {
        c = (c + u32::from(bl_count[bits - 1])) << 1;
        next_code[bits] = c as u16;
    }
    for n in 0..=max_code {
        let l = usize::from(len[n]);
        if l == 0 {
            continue;
        }
        code[n] = bi_reverse(u32::from(next_code[l]), l);
        next_code[l] = next_code[l].wrapping_add(1);
    }
}

impl Static {
    fn new() -> Static {
        let mut s = Static {
            ltree_code: [0; L_CODES + 2],
            ltree_len: [0; L_CODES + 2],
            dtree_code: [0; D_CODES],
            length_code: [0; 256],
            dist_code: [0; 512],
            base_length: [0; LENGTH_CODES],
            base_dist: [0; D_CODES],
        };
        let mut length = 0usize;
        let mut code = 0usize;
        while code < LENGTH_CODES - 1 {
            s.base_length[code] = length as u16;
            for _ in 0..(1usize << EXTRA_LBITS[code]) {
                s.length_code[length] = code as u8;
                length += 1;
            }
            code += 1;
        }
        // Length 258 has a code of its own.
        s.length_code[length - 1] = code as u8;
        let mut dist = 0usize;
        code = 0;
        while code < 16 {
            s.base_dist[code] = dist as u16;
            for _ in 0..(1usize << EXTRA_DBITS[code]) {
                s.dist_code[dist] = code as u8;
                dist += 1;
            }
            code += 1;
        }
        dist >>= 7;
        while code < D_CODES {
            s.base_dist[code] = (dist << 7) as u16;
            for _ in 0..(1usize << (EXTRA_DBITS[code] - 7)) {
                s.dist_code[256 + dist] = code as u8;
                dist += 1;
            }
            code += 1;
        }
        let mut bl_count = [0u16; MAX_BITS + 1];
        for (n, l) in s.ltree_len.iter_mut().enumerate() {
            *l = match n {
                0..=143 => 8,
                144..=255 => 9,
                256..=279 => 7,
                _ => 8,
            };
            bl_count[usize::from(*l)] += 1;
        }
        let len = s.ltree_len;
        gen_codes(&mut s.ltree_code, &len, L_CODES + 1, &bl_count);
        for (n, c) in s.dtree_code.iter_mut().enumerate() {
            *c = bi_reverse(n as u32, 5);
        }
        s
    }

    fn d_code(&self, dist: usize) -> usize {
        usize::from(if dist < 256 {
            self.dist_code[dist]
        } else {
            self.dist_code[256 + (dist >> 7)]
        })
    }
}

/// A dynamic tree: `ct_data`'s frequency or code, and length; parents apart.
struct Tree {
    freq: Vec<u16>,
    code: Vec<u16>,
    len: Vec<u16>,
    dad: Vec<u16>,
    max_code: usize,
}

impl Tree {
    fn new(n: usize) -> Tree {
        Tree {
            freq: vec![0; n],
            code: vec![0; n],
            len: vec![0; n],
            dad: vec![0; n],
            max_code: 0,
        }
    }
}

/// Which tree `build_tree` builds: its static lengths, extra bits, and bounds.
#[derive(Clone, Copy)]
enum Desc {
    L,
    D,
    Bl,
}

struct Bits {
    out: Vec<u8>,
    buf: u64,
    valid: u32,
}

impl Bits {
    fn send(&mut self, value: u32, length: usize) {
        self.buf |= u64::from(value) << self.valid;
        self.valid += length as u32;
        while self.valid >= 8 {
            self.out.push(self.buf as u8);
            self.buf >>= 8;
            self.valid -= 8;
        }
    }

    fn windup(&mut self) {
        if self.valid > 0 {
            self.out.push(self.buf as u8);
        }
        self.buf = 0;
        self.valid = 0;
    }
}

struct State<'a> {
    st: &'a Static,
    input: &'a [u8],
    next_in: usize,
    window: Vec<u8>,
    prev: Vec<u16>,
    head: Vec<u16>,
    ins_h: u32,
    high_water: usize,
    strstart: usize,
    block_start: i64,
    match_start: usize,
    lookahead: usize,
    insert: usize,
    match_length: usize,
    prev_length: usize,
    prev_match: usize,
    match_available: bool,
    max_chain: usize,
    max_lazy: usize,
    good_match: usize,
    nice_match: usize,
    ltree: Tree,
    dtree: Tree,
    bltree: Tree,
    bl_count: [u16; MAX_BITS + 1],
    heap: [usize; HEAP_SIZE],
    heap_len: usize,
    heap_max: usize,
    depth: [u8; HEAP_SIZE],
    sym_buf: Vec<u8>,
    opt_len: u64,
    static_len: u64,
    bits: Bits,
}

impl State<'_> {
    fn update_hash(&mut self, c: u8) {
        self.ins_h = ((self.ins_h << HASH_SHIFT) ^ u32::from(c)) & HASH_MASK;
    }

    /// INSERT_STRING: the previous head of the string's hash chain.
    fn insert_string(&mut self, s: usize) -> usize {
        self.update_hash(self.window[s + MIN_MATCH - 1]);
        let h = self.ins_h as usize;
        let head = self.head[h];
        self.prev[s & W_MASK] = head;
        self.head[h] = s as u16;
        usize::from(head)
    }

    fn slide_hash(&mut self) {
        for p in self.head.iter_mut().chain(self.prev.iter_mut()) {
            *p = p.saturating_sub(W_SIZE as u16);
        }
    }

    fn fill_window(&mut self) {
        loop {
            let mut more = WINDOW_SIZE - self.lookahead - self.strstart;
            if self.strstart >= W_SIZE + MAX_DIST {
                self.window.copy_within(W_SIZE..2 * W_SIZE - more, 0);
                self.match_start = self.match_start.wrapping_sub(W_SIZE);
                self.strstart -= W_SIZE;
                self.block_start -= W_SIZE as i64;
                if self.insert > self.strstart {
                    self.insert = self.strstart;
                }
                self.slide_hash();
                more += W_SIZE;
            }
            let avail = self.input.len() - self.next_in;
            if avail == 0 {
                break;
            }
            let n = avail.min(more);
            let at = self.strstart + self.lookahead;
            self.window[at..at + n].copy_from_slice(&self.input[self.next_in..self.next_in + n]);
            self.next_in += n;
            self.lookahead += n;
            if self.lookahead + self.insert >= MIN_MATCH {
                let mut s = self.strstart - self.insert;
                self.ins_h = u32::from(self.window[s]);
                self.update_hash(self.window[s + 1]);
                while self.insert > 0 {
                    self.update_hash(self.window[s + MIN_MATCH - 1]);
                    let h = self.ins_h as usize;
                    self.prev[s & W_MASK] = self.head[h];
                    self.head[h] = s as u16;
                    s += 1;
                    self.insert -= 1;
                    if self.lookahead + self.insert < MIN_MATCH {
                        break;
                    }
                }
            }
            if self.lookahead >= MIN_LOOKAHEAD || self.next_in == self.input.len() {
                break;
            }
        }
        // Bytes past the input are zeros, as zlib clears them, so that a match running
        // past the input compares alike.
        if self.high_water < WINDOW_SIZE {
            let curr = self.strstart + self.lookahead;
            if self.high_water < curr {
                let init = (WINDOW_SIZE - curr).min(WIN_INIT);
                self.window[curr..curr + init].fill(0);
                self.high_water = curr + init;
            } else if self.high_water < curr + WIN_INIT {
                let init = (curr + WIN_INIT - self.high_water).min(WINDOW_SIZE - self.high_water);
                self.window[self.high_water..self.high_water + init].fill(0);
                self.high_water += init;
            }
        }
    }

    fn longest_match(&mut self, mut cur_match: usize) -> usize {
        let mut chain_length = self.max_chain;
        let scan = self.strstart;
        let mut best_len = self.prev_length;
        let mut nice_match = self.nice_match;
        let limit = self.strstart.saturating_sub(MAX_DIST);
        let strend = scan + MAX_MATCH;
        let w = &self.window;
        let mut scan_end1 = w[scan + best_len - 1];
        let mut scan_end = w[scan + best_len];
        if self.prev_length >= self.good_match {
            chain_length >>= 2;
        }
        if nice_match > self.lookahead {
            nice_match = self.lookahead;
        }
        loop {
            let m = cur_match;
            if w[m + best_len] == scan_end
                && w[m + best_len - 1] == scan_end1
                && w[m] == w[scan]
                && w[m + 1] == w[scan + 1]
            {
                // zlib compares from the third byte on, eight at a time, and stops at
                // the first difference or at MAX_MATCH.
                let mut s = scan + 2;
                let mut mm = m + 2;
                loop {
                    let mut stop = false;
                    for _ in 0..8 {
                        s += 1;
                        mm += 1;
                        if w[s] != w[mm] {
                            stop = true;
                            break;
                        }
                    }
                    if stop || s >= strend {
                        break;
                    }
                }
                let len = MAX_MATCH - (strend - s);
                if len > best_len {
                    self.match_start = cur_match;
                    best_len = len;
                    if len >= nice_match {
                        break;
                    }
                    scan_end1 = w[scan + best_len - 1];
                    scan_end = w[scan + best_len];
                }
            }
            cur_match = usize::from(self.prev[cur_match & W_MASK]);
            if cur_match <= limit {
                break;
            }
            chain_length -= 1;
            if chain_length == 0 {
                break;
            }
        }
        best_len.min(self.lookahead)
    }

    fn tally_lit(&mut self, c: u8) -> bool {
        self.sym_buf.extend_from_slice(&[0, 0, c]);
        self.ltree.freq[usize::from(c)] += 1;
        self.sym_buf.len() == SYM_END
    }

    fn tally_dist(&mut self, dist: usize, len: usize) -> bool {
        self.sym_buf
            .extend_from_slice(&[dist as u8, (dist >> 8) as u8, len as u8]);
        self.ltree.freq[usize::from(self.st.length_code[len]) + LITERALS + 1] += 1;
        self.dtree.freq[self.st.d_code(dist - 1)] += 1;
        self.sym_buf.len() == SYM_END
    }

    fn flush_block(&mut self, last: bool) {
        let stored = (self.strstart as i64 - self.block_start) as usize;
        let buf = (self.block_start >= 0).then_some(self.block_start as usize);
        self.tr_flush_block(buf, stored, last);
        self.block_start = self.strstart as i64;
    }

    fn deflate_fast(&mut self) {
        loop {
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead == 0 {
                    break;
                }
            }
            let mut hash_head = 0;
            if self.lookahead >= MIN_MATCH {
                hash_head = self.insert_string(self.strstart);
            }
            if hash_head != 0 && self.strstart - hash_head <= MAX_DIST {
                self.match_length = self.longest_match(hash_head);
            }
            let bflush;
            if self.match_length >= MIN_MATCH {
                bflush = self.tally_dist(
                    self.strstart - self.match_start,
                    self.match_length - MIN_MATCH,
                );
                self.lookahead -= self.match_length;
                if self.match_length <= self.max_lazy && self.lookahead >= MIN_MATCH {
                    self.match_length -= 1;
                    loop {
                        self.strstart += 1;
                        self.insert_string(self.strstart);
                        self.match_length -= 1;
                        if self.match_length == 0 {
                            break;
                        }
                    }
                    self.strstart += 1;
                } else {
                    self.strstart += self.match_length;
                    self.match_length = 0;
                    self.ins_h = u32::from(self.window[self.strstart]);
                    self.update_hash(self.window[self.strstart + 1]);
                }
            } else {
                bflush = self.tally_lit(self.window[self.strstart]);
                self.lookahead -= 1;
                self.strstart += 1;
            }
            if bflush {
                self.flush_block(false);
            }
        }
        self.flush_block(true);
    }

    fn deflate_slow(&mut self) {
        loop {
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead == 0 {
                    break;
                }
            }
            let mut hash_head = 0;
            if self.lookahead >= MIN_MATCH {
                hash_head = self.insert_string(self.strstart);
            }
            self.prev_length = self.match_length;
            self.prev_match = self.match_start;
            self.match_length = MIN_MATCH - 1;
            if hash_head != 0
                && self.prev_length < self.max_lazy
                && self.strstart - hash_head <= MAX_DIST
            {
                self.match_length = self.longest_match(hash_head);
                if self.match_length <= 5
                    && self.match_length == MIN_MATCH
                    && self.strstart - self.match_start > TOO_FAR
                {
                    self.match_length = MIN_MATCH - 1;
                }
            }
            if self.prev_length >= MIN_MATCH && self.match_length <= self.prev_length {
                let max_insert = self.strstart + self.lookahead - MIN_MATCH;
                let bflush = self.tally_dist(
                    self.strstart - 1 - self.prev_match,
                    self.prev_length - MIN_MATCH,
                );
                self.lookahead -= self.prev_length - 1;
                self.prev_length -= 2;
                loop {
                    self.strstart += 1;
                    if self.strstart <= max_insert {
                        self.insert_string(self.strstart);
                    }
                    self.prev_length -= 1;
                    if self.prev_length == 0 {
                        break;
                    }
                }
                self.match_available = false;
                self.match_length = MIN_MATCH - 1;
                self.strstart += 1;
                if bflush {
                    self.flush_block(false);
                }
            } else if self.match_available {
                if self.tally_lit(self.window[self.strstart - 1]) {
                    self.flush_block(false);
                }
                self.strstart += 1;
                self.lookahead -= 1;
            } else {
                self.match_available = true;
                self.strstart += 1;
                self.lookahead -= 1;
            }
        }
        if self.match_available {
            self.tally_lit(self.window[self.strstart - 1]);
            self.match_available = false;
        }
        self.flush_block(true);
    }

    fn tree(&mut self, d: Desc) -> &mut Tree {
        match d {
            Desc::L => &mut self.ltree,
            Desc::D => &mut self.dtree,
            Desc::Bl => &mut self.bltree,
        }
    }

    fn smaller(&self, d: Desc, n: usize, m: usize) -> bool {
        let t = match d {
            Desc::L => &self.ltree,
            Desc::D => &self.dtree,
            Desc::Bl => &self.bltree,
        };
        t.freq[n] < t.freq[m] || (t.freq[n] == t.freq[m] && self.depth[n] <= self.depth[m])
    }

    fn pqdownheap(&mut self, d: Desc, mut k: usize) {
        let v = self.heap[k];
        let mut j = k << 1;
        while j <= self.heap_len {
            if j < self.heap_len && self.smaller(d, self.heap[j + 1], self.heap[j]) {
                j += 1;
            }
            if self.smaller(d, v, self.heap[j]) {
                break;
            }
            self.heap[k] = self.heap[j];
            k = j;
            j <<= 1;
        }
        self.heap[k] = v;
    }

    fn static_len_of(&self, d: Desc, n: usize) -> Option<u16> {
        match d {
            Desc::L => Some(self.st.ltree_len[n]),
            Desc::D => Some(5),
            Desc::Bl => None,
        }
    }

    fn build_tree(&mut self, d: Desc) {
        let (elems, extra, base, max_length): (usize, &[u8], usize, usize) = match d {
            Desc::L => (L_CODES, &EXTRA_LBITS, LITERALS + 1, MAX_BITS),
            Desc::D => (D_CODES, &EXTRA_DBITS, 0, MAX_BITS),
            Desc::Bl => (BL_CODES, &EXTRA_BLBITS, 0, MAX_BL_BITS),
        };
        let mut max_code: isize = -1;
        self.heap_len = 0;
        self.heap_max = HEAP_SIZE;
        for n in 0..elems {
            if self.tree(d).freq[n] != 0 {
                self.heap_len += 1;
                self.heap[self.heap_len] = n;
                max_code = n as isize;
                self.depth[n] = 0;
            } else {
                self.tree(d).len[n] = 0;
            }
        }
        while self.heap_len < 2 {
            let node = if max_code < 2 {
                max_code += 1;
                max_code as usize
            } else {
                0
            };
            self.heap_len += 1;
            self.heap[self.heap_len] = node;
            self.tree(d).freq[node] = 1;
            self.depth[node] = 0;
            self.opt_len = self.opt_len.wrapping_sub(1);
            if let Some(l) = self.static_len_of(d, node) {
                self.static_len = self.static_len.wrapping_sub(u64::from(l));
            }
        }
        let max_code = max_code as usize;
        self.tree(d).max_code = max_code;
        for n in (1..=self.heap_len / 2).rev() {
            self.pqdownheap(d, n);
        }
        let mut node = elems;
        loop {
            let n = self.heap[1];
            self.heap[1] = self.heap[self.heap_len];
            self.heap_len -= 1;
            self.pqdownheap(d, 1);
            let m = self.heap[1];
            self.heap_max -= 1;
            self.heap[self.heap_max] = n;
            self.heap_max -= 1;
            self.heap[self.heap_max] = m;
            let t = self.tree(d);
            t.freq[node] = t.freq[n].wrapping_add(t.freq[m]);
            t.dad[n] = node as u16;
            t.dad[m] = node as u16;
            self.depth[node] = self.depth[n].max(self.depth[m]) + 1;
            self.heap[1] = node;
            node += 1;
            self.pqdownheap(d, 1);
            if self.heap_len < 2 {
                break;
            }
        }
        self.heap_max -= 1;
        self.heap[self.heap_max] = self.heap[1];
        self.gen_bitlen(d, max_code, extra, base, max_length);
        let bl_count = self.bl_count;
        let t = self.tree(d);
        gen_codes(&mut t.code, &t.len, max_code, &bl_count);
    }

    fn gen_bitlen(&mut self, d: Desc, max_code: usize, extra: &[u8], base: usize, max_len: usize) {
        self.bl_count = [0; MAX_BITS + 1];
        let root = self.heap[self.heap_max];
        self.tree(d).len[root] = 0;
        let mut overflow = 0i32;
        let mut h = self.heap_max + 1;
        while h < HEAP_SIZE {
            let n = self.heap[h];
            let t = self.tree(d);
            let mut bits = usize::from(t.len[usize::from(t.dad[n])]) + 1;
            if bits > max_len {
                bits = max_len;
                overflow += 1;
            }
            t.len[n] = bits as u16;
            h += 1;
            if n > max_code {
                continue;
            }
            self.bl_count[bits] += 1;
            let xbits = if n >= base {
                usize::from(extra[n - base])
            } else {
                0
            };
            let f = u64::from(self.tree(d).freq[n]);
            self.opt_len = self.opt_len.wrapping_add(f * (bits + xbits) as u64);
            if let Some(l) = self.static_len_of(d, n) {
                self.static_len = self
                    .static_len
                    .wrapping_add(f * (usize::from(l) + xbits) as u64);
            }
        }
        if overflow == 0 {
            return;
        }
        loop {
            let mut bits = max_len - 1;
            while self.bl_count[bits] == 0 {
                bits -= 1;
            }
            self.bl_count[bits] -= 1;
            self.bl_count[bits + 1] += 2;
            self.bl_count[max_len] -= 1;
            overflow -= 2;
            if overflow <= 0 {
                break;
            }
        }
        let mut h = HEAP_SIZE;
        for bits in (1..=max_len).rev() {
            let mut n = self.bl_count[bits];
            while n != 0 {
                h -= 1;
                let m = self.heap[h];
                if m > max_code {
                    continue;
                }
                let t = self.tree(d);
                if usize::from(t.len[m]) != bits {
                    let f = u64::from(t.freq[m]);
                    let old = u64::from(t.len[m]);
                    t.len[m] = bits as u16;
                    self.opt_len = self
                        .opt_len
                        .wrapping_add((bits as u64).wrapping_sub(old).wrapping_mul(f));
                }
                n -= 1;
            }
        }
    }

    fn scan_tree(&mut self, which: Desc) {
        let (len, max_code) = {
            let t = self.tree(which);
            let mc = t.max_code;
            // The guard zlib writes after the last code.
            t.len[mc + 1] = 0xffff;
            (t.len.clone(), mc)
        };
        let mut prevlen: i32 = -1;
        let mut nextlen = i32::from(len[0]);
        let mut count = 0;
        let (mut max_count, mut min_count) = if nextlen == 0 { (138, 3) } else { (7, 4) };
        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = i32::from(len[n + 1]);
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                self.bltree.freq[curlen as usize] += count as u16;
            } else if curlen != 0 {
                if curlen != prevlen {
                    self.bltree.freq[curlen as usize] += 1;
                }
                self.bltree.freq[REP_3_6] += 1;
            } else if count <= 10 {
                self.bltree.freq[REPZ_3_10] += 1;
            } else {
                self.bltree.freq[REPZ_11_138] += 1;
            }
            count = 0;
            prevlen = curlen;
            (max_count, min_count) = if nextlen == 0 {
                (138, 3)
            } else if curlen == nextlen {
                (6, 3)
            } else {
                (7, 4)
            };
        }
    }

    fn send_bl(&mut self, c: usize) {
        let (code, len) = (self.bltree.code[c], self.bltree.len[c]);
        self.bits.send(u32::from(code), usize::from(len));
    }

    fn send_tree(&mut self, which: Desc, max_code: usize) {
        let len = self.tree(which).len.clone();
        let mut prevlen: i32 = -1;
        let mut nextlen = i32::from(len[0]);
        let mut count = 0;
        let (mut max_count, mut min_count) = if nextlen == 0 { (138, 3) } else { (7, 4) };
        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = i32::from(len[n + 1]);
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                while count != 0 {
                    self.send_bl(curlen as usize);
                    count -= 1;
                }
            } else if curlen != 0 {
                if curlen != prevlen {
                    self.send_bl(curlen as usize);
                    count -= 1;
                }
                self.send_bl(REP_3_6);
                self.bits.send((count - 3) as u32, 2);
            } else if count <= 10 {
                self.send_bl(REPZ_3_10);
                self.bits.send((count - 3) as u32, 3);
            } else {
                self.send_bl(REPZ_11_138);
                self.bits.send((count - 11) as u32, 7);
            }
            count = 0;
            prevlen = curlen;
            (max_count, min_count) = if nextlen == 0 {
                (138, 3)
            } else if curlen == nextlen {
                (6, 3)
            } else {
                (7, 4)
            };
        }
    }

    fn build_bl_tree(&mut self) -> usize {
        self.scan_tree(Desc::L);
        self.scan_tree(Desc::D);
        self.build_tree(Desc::Bl);
        let mut max_blindex = BL_CODES - 1;
        while max_blindex >= 3 {
            if self.bltree.len[BL_ORDER[max_blindex]] != 0 {
                break;
            }
            max_blindex -= 1;
        }
        self.opt_len = self
            .opt_len
            .wrapping_add(3 * (max_blindex as u64 + 1) + 5 + 5 + 4);
        max_blindex
    }

    fn compress_block(&mut self, dynamic: bool) {
        let st = self.st;
        let syms = std::mem::take(&mut self.sym_buf);
        for &[d0, d1, l] in syms.as_chunks::<3>().0 {
            let mut dist = usize::from(d0) | usize::from(d1) << 8;
            let lc = usize::from(l);
            if dist == 0 {
                self.send_l(dynamic, lc);
            } else {
                let code = usize::from(st.length_code[lc]);
                self.send_l(dynamic, code + LITERALS + 1);
                let extra = usize::from(EXTRA_LBITS[code]);
                if extra != 0 {
                    self.bits
                        .send((lc - usize::from(st.base_length[code])) as u32, extra);
                }
                dist -= 1;
                let code = st.d_code(dist);
                if dynamic {
                    let (c, l) = (self.dtree.code[code], self.dtree.len[code]);
                    self.bits.send(u32::from(c), usize::from(l));
                } else {
                    self.bits.send(u32::from(st.dtree_code[code]), 5);
                }
                let extra = usize::from(EXTRA_DBITS[code]);
                if extra != 0 {
                    self.bits
                        .send((dist - usize::from(st.base_dist[code])) as u32, extra);
                }
            }
        }
        self.send_l(dynamic, END_BLOCK);
        self.sym_buf = syms;
        self.sym_buf.clear();
    }

    fn send_l(&mut self, dynamic: bool, c: usize) {
        let (code, len) = if dynamic {
            (self.ltree.code[c], self.ltree.len[c])
        } else {
            (self.st.ltree_code[c], self.st.ltree_len[c])
        };
        self.bits.send(u32::from(code), usize::from(len));
    }

    fn init_block(&mut self) {
        self.ltree.freq[..L_CODES].fill(0);
        self.dtree.freq[..D_CODES].fill(0);
        self.bltree.freq[..BL_CODES].fill(0);
        self.ltree.freq[END_BLOCK] = 1;
        self.opt_len = 0;
        self.static_len = 0;
        self.sym_buf.clear();
    }

    fn tr_flush_block(&mut self, buf: Option<usize>, stored_len: usize, last: bool) {
        self.build_tree(Desc::L);
        self.build_tree(Desc::D);
        let max_blindex = self.build_bl_tree();
        let mut opt_lenb = (self.opt_len.wrapping_add(3 + 7)) >> 3;
        let static_lenb = (self.static_len.wrapping_add(3 + 7)) >> 3;
        if static_lenb <= opt_lenb {
            opt_lenb = static_lenb;
        }
        let last_bit = u32::from(last);
        match buf {
            Some(start) if stored_len as u64 + 4 <= opt_lenb => {
                self.bits.send(last_bit, 3);
                self.bits.windup();
                let n = stored_len as u16;
                self.bits.out.extend_from_slice(&n.to_le_bytes());
                self.bits.out.extend_from_slice(&(!n).to_le_bytes());
                self.bits
                    .out
                    .extend_from_slice(&self.window[start..start + stored_len]);
                self.sym_buf.clear();
            }
            _ if static_lenb == opt_lenb => {
                self.bits.send((1 << 1) + last_bit, 3);
                self.compress_block(false);
            }
            _ => {
                self.bits.send((2 << 1) + last_bit, 3);
                let (lcodes, dcodes) = (self.ltree.max_code + 1, self.dtree.max_code + 1);
                let blcodes = max_blindex + 1;
                self.bits.send((lcodes - 257) as u32, 5);
                self.bits.send((dcodes - 1) as u32, 5);
                self.bits.send((blcodes - 4) as u32, 4);
                for &o in &BL_ORDER[..blcodes] {
                    self.bits.send(u32::from(self.bltree.len[o]), 3);
                }
                self.send_tree(Desc::L, lcodes - 1);
                self.send_tree(Desc::D, dcodes - 1);
                self.compress_block(true);
            }
        }
        self.init_block();
        if last {
            self.bits.windup();
        }
    }
}

fn adler32(b: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut s) = (1u32, 0u32);
    for chunk in b.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            s += a;
        }
        a %= MOD;
        s %= MOD;
    }
    (s << 16) | a
}

/// Compress `input` in one call using zlib's default window, memory and strategy.
/// Return `None` for levels outside 1–9.
pub fn compress(input: &[u8], level: i32) -> Option<Vec<u8>> {
    let (good, lazy, nice, chain, slow) = *CONFIG.get(usize::try_from(level).ok()?)?;
    if level == 0 {
        return None;
    }
    let st = Static::new();
    let mut s = State {
        st: &st,
        input,
        next_in: 0,
        window: vec![0; WINDOW_SIZE],
        prev: vec![0; W_SIZE],
        head: vec![0; HASH_SIZE],
        ins_h: 0,
        high_water: 0,
        strstart: 0,
        block_start: 0,
        match_start: 0,
        lookahead: 0,
        insert: 0,
        match_length: MIN_MATCH - 1,
        prev_length: MIN_MATCH - 1,
        prev_match: 0,
        match_available: false,
        max_chain: chain,
        max_lazy: lazy,
        good_match: good,
        nice_match: nice,
        ltree: Tree::new(HEAP_SIZE),
        dtree: Tree::new(2 * D_CODES + 1),
        bltree: Tree::new(2 * BL_CODES + 1),
        bl_count: [0; MAX_BITS + 1],
        heap: [0; HEAP_SIZE],
        heap_len: 0,
        heap_max: 0,
        depth: [0; HEAP_SIZE],
        sym_buf: Vec::with_capacity(SYM_END),
        opt_len: 0,
        static_len: 0,
        bits: Bits {
            out: Vec::with_capacity(input.len() / 2 + 64),
            buf: 0,
            valid: 0,
        },
    };
    s.init_block();
    let flags: u16 = match level {
        0 | 1 => 0,
        2..=5 => 1,
        6 => 2,
        _ => 3,
    };
    let mut header: u16 = (8 + ((W_BITS as u16 - 8) << 4)) << 8 | flags << 6;
    header += 31 - header % 31;
    s.bits.out.extend_from_slice(&header.to_be_bytes());
    if slow {
        s.deflate_slow();
    } else {
        s.deflate_fast();
    }
    let mut out = s.bits.out;
    out.extend_from_slice(&adler32(input).to_be_bytes());
    Some(out)
}
