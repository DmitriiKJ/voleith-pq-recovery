//! SHA-256 and RIPEMD-160 of the public key, written once over an abstract "constraint backend".
//! The public key is the witness, or the output of the scalar multiplication of [`crate::ec`].
//!
//! Every wire is either a public constant or a polynomial of some degree in the committed
//! bits. XOR is free, AND multiplies degrees. A wire is *committed* (becomes a fresh
//! witness bit plus one constraint) only when a product would exceed the degree budget
//! `dmax`, or when the circuit asks for it. All three backends (witness, prover,
//! verifier) run this same code, so they agree on the commit order.
//!
//! Additions mod 2^32 are carry-save trees whose output is committed, see [`Ctx::sum`].

use crate::pubkey::Target;

pub trait Core {
    type P: Clone;
    fn deg(&self, p: &Self::P) -> usize;
    fn xor(&mut self, a: &Self::P, b: &Self::P) -> Self::P;
    /// a XOR 1
    fn not(&mut self, a: &Self::P) -> Self::P;
    fn mul(&mut self, a: &Self::P, b: &Self::P) -> Self::P;
    /// Fresh committed bit holding the witness value `val` (used for the key and for the outputs of the RIPEMD-160 steps).
    fn input(&mut self, val: bool) -> Self::P;
    /// Fresh committed bit equal to `a`, plus the constraint `new - a = 0`.
    fn commit(&mut self, a: &Self::P) -> Self::P;
    fn assert_zero(&mut self, a: &Self::P);
    /// A constraint between constants that does not hold: the statement is false whatever the witness.
    fn fail(&mut self);
    /// The value of a wire, where the backend knows the witness (the verifier answers `false`).
    /// It only chooses the values of bits committed with [`Core::input`], never the shape of the circuit.
    fn val(&self, a: &Self::P) -> bool;
}

#[derive(Clone)]
pub enum Bit<P> {
    C(bool),
    V(P),
}

pub type Word<P> = [Bit<P>; 32];

/// What a sum is made to equal.
pub enum Out<'a, P, const N: usize = 32> {
    /// Fresh committed bits.
    Commit,
    /// A public constant (its low `N` bits).
    Const(u64),
    /// A word that is already there; its bits may have any degree within the budget.
    Word(&'a [Bit<P>; N]),
}
impl<P, const N: usize> Clone for Out<'_, P, N> {
    fn clone(&self) -> Self { *self }
}
impl<P, const N: usize> Copy for Out<'_, P, N> {}

/// A word of 64 bits, least significant first, for SHA-512.
pub type Word64<P> = [Bit<P>; 64];

/// A carry-save tree for one column of a multi-operand sum, the same in every column.
///
/// Bits are numbered: the `n` operand bits, the `n - 1` carries from the column below, then the sum bit of each
/// full adder. Full adder `j` sends its carry to carry slot `j` of the next column; the last three bits (`fin`)
/// give the output bit and the last carry.
#[derive(Clone, PartialEq, Eq)]
struct Plan {
    fas: Vec<[u8; 3]>,
    fin: [u8; 3],
}

pub struct Ctx<C: Core> {
    pub core: C,
    pub dmax: usize,
    /// Plans found so far, by operand degrees and output degree.
    plans: Vec<(Vec<u8>, u8, Option<Plan>)>,
}

impl<C: Core> Ctx<C> {
    pub fn new(core: C, dmax: usize) -> Self {
        Ctx { core, dmax, plans: Vec::new() }
    }
    pub fn deg(&self, a: &Bit<C::P>) -> usize {
        match a {
            Bit::C(_) => 0,
            Bit::V(p) => self.core.deg(p),
        }
    }
    pub fn xor(&mut self, a: &Bit<C::P>, b: &Bit<C::P>) -> Bit<C::P> {
        match (a, b) {
            (Bit::C(x), Bit::C(y)) => Bit::C(x ^ y),
            (Bit::C(x), Bit::V(p)) | (Bit::V(p), Bit::C(x)) => {
                if *x {
                    Bit::V(self.core.not(p))
                } else {
                    Bit::V(p.clone())
                }
            }
            (Bit::V(p), Bit::V(q)) => Bit::V(self.core.xor(p, q)),
        }
    }
    pub fn commit(&mut self, a: &Bit<C::P>) -> Bit<C::P> {
        match a {
            Bit::C(_) => a.clone(),
            Bit::V(p) => Bit::V(self.core.commit(p)),
        }
    }
    /// Commits `a` if its degree is above 1 (so it costs one witness bit at most once).
    pub fn lower(&mut self, a: &Bit<C::P>) -> Bit<C::P> {
        if self.deg(a) > 1 { self.commit(a) } else { a.clone() }
    }
    pub fn and(&mut self, a: &Bit<C::P>, b: &Bit<C::P>) -> Bit<C::P> {
        match (a, b) {
            (Bit::C(false), _) | (_, Bit::C(false)) => Bit::C(false),
            (Bit::C(true), x) | (x, Bit::C(true)) => x.clone(),
            _ => {
                let (mut a, mut b) = (a.clone(), b.clone());
                while self.deg(&a) + self.deg(&b) > self.dmax {
                    if self.deg(&a) >= self.deg(&b) { a = self.commit(&a) } else { b = self.commit(&b) }
                }
                match (&a, &b) {
                    (Bit::V(p), Bit::V(q)) => Bit::V(self.core.mul(p, q)),
                    _ => unreachable!(),
                }
            }
        }
    }
    pub fn assert_eq_const(&mut self, a: &Bit<C::P>, k: bool) {
        match a {
            Bit::C(x) => {
                if *x != k {
                    self.core.fail()
                }
            }
            Bit::V(p) => {
                let z = if k { self.core.not(p) } else { p.clone() };
                self.core.assert_zero(&z)
            }
        }
    }

    pub fn word_const(&self, v: u32) -> Word<C::P> {
        std::array::from_fn(|i| Bit::C((v >> i) & 1 == 1))
    }
    /// The low `N` bits of `v` as constants.
    pub fn wide_const<const N: usize>(&self, v: u64) -> [Bit<C::P>; N] {
        std::array::from_fn(|i| Bit::C(i < 64 && (v >> i) & 1 == 1))
    }
    pub fn lower_word<const N: usize>(&mut self, w: &[Bit<C::P>; N]) -> [Bit<C::P>; N] {
        std::array::from_fn(|i| self.lower(&w[i]))
    }
    pub fn not(&mut self, a: &Bit<C::P>) -> Bit<C::P> {
        self.xor(a, &Bit::C(true))
    }
    pub fn val(&self, a: &Bit<C::P>) -> bool {
        match a {
            Bit::C(x) => *x,
            Bit::V(p) => self.core.val(p),
        }
    }
    pub fn word_val(&self, w: &Word<C::P>) -> u32 {
        w.iter().enumerate().fold(0, |a, (i, b)| a | (self.val(b) as u32) << i)
    }
    /// 32 fresh committed bits with the value `v`, under no constraint yet.
    pub fn input_word(&mut self, v: u32) -> Word<C::P> {
        std::array::from_fn(|i| Bit::V(self.core.input((v >> i) & 1 == 1)))
    }
    /// `w` rotated left by `n`.
    fn rol(w: &Word<C::P>, n: usize) -> Word<C::P> {
        std::array::from_fn(|i| w[(i + 32 - n) % 32].clone())
    }
    fn word_deg<const N: usize>(&self, w: &[Bit<C::P>; N]) -> u8 {
        w.iter().map(|b| self.deg(b)).max().unwrap() as u8
    }
    /// `rotr(x, r[0]) ^ rotr(x, r[1]) ^ rotr(x, r[2])`; with `shift`, the last one is `x >> r[2]`.
    pub(crate) fn sigma<const N: usize>(&mut self, x: &[Bit<C::P>; N], r: [usize; 3], shift: bool) -> [Bit<C::P>; N] {
        std::array::from_fn(|i| {
            let t = self.xor(&x[(i + r[0]) % N], &x[(i + r[1]) % N]);
            if shift && i + r[2] >= N { t } else { self.xor(&t, &x[(i + r[2]) % N]) }
        })
    }

    /// The three bits sorted by degree.
    fn by_degree<'a>(&self, b: [&'a Bit<C::P>; 3]) -> [&'a Bit<C::P>; 3] {
        let mut b = b;
        b.sort_by_key(|x| self.deg(x));
        b
    }

    /// Carry of a full adder: `maj(x, y, w) = (x ^ w)(y ^ w) ^ w` with `w` the bit of lowest degree.
    fn carry(&mut self, bits: [&Bit<C::P>; 3]) -> Bit<C::P> {
        let [w, x, y] = self.by_degree(bits);
        let (xw, yw) = (self.xor(x, w), self.xor(y, w));
        let m = self.and(&xw, &yw);
        self.xor(&m, w)
    }

    /// The carry-save plan for words of bit degrees `degs` and output bits of degree `dz`, or `None` if some carry
    /// would exceed the degree budget. Full adders take the bits of lowest degree first; the degrees of one column
    /// are iterated until plan and carries settle, so every column can use the same plan.
    fn plan(&mut self, degs: &[u8], dz: u8) -> Option<Plan> {
        if let Some((_, _, p)) = self.plans.iter().find(|(d, z, _)| d == degs && *z == dz) {
            return p.clone();
        }
        let n = degs.len();
        let mut carries = vec![0u8; n - 1];
        let mut prev: Option<Plan> = None;
        let mut found = None;
        for _ in 0..16 {
            let mut d: Vec<u8> = degs.iter().chain(&carries).copied().collect();
            let mut avail: Vec<u8> = (0..d.len() as u8).collect();
            let (mut fas, mut next) = (Vec::new(), Vec::new());
            while avail.len() > 3 {
                avail.sort_by_key(|&i| (d[i as usize], i));
                let t = [avail[0], avail[1], avail[2]];
                next.push(d[t[1] as usize] + d[t[2] as usize]);
                avail.drain(..3);
                avail.push(d.len() as u8);
                d.push(d[t[2] as usize]);
                fas.push(t);
            }
            avail.sort_by_key(|&i| (d[i as usize], i));
            let t = [d[avail[0] as usize], d[avail[1] as usize], d[avail[2] as usize]];
            next.push((t[1] + t[2]).min(t[1] + t[0].max(dz)));
            if next.iter().any(|&x| x as usize > self.dmax) {
                break;
            }
            let p = Plan { fas, fin: [avail[0], avail[1], avail[2]] };
            if next == carries && prev.as_ref() == Some(&p) {
                found = Some(p);
                break;
            }
            (carries, prev) = (next, Some(p));
        }
        self.plans.push((degs.to_vec(), dz, found.clone()));
        found
    }

    /// Sum of `ops` (plus one if `cin`) mod 2^N as one carry-save tree.
    ///
    /// Output bit `z` is the XOR of its column: a bit of `out`, or else a committed bit. As `z = x ^ y ^ w`
    /// is then a constraint, the last carry of a column is taken as `(x ^ y)(z ^ x) ^ y`, which leaves out
    /// the bit `w` of highest degree.
    fn sum_direct<const N: usize>(&mut self, ops: &[&[Bit<C::P>; N]], cin: bool, out_word: Out<C::P, N>, plan: &Plan) -> [Bit<C::P>; N] {
        let n = ops.len();
        // Bits of the column beyond the operands: the carries from below, then the sum bits.
        let mut own: Vec<Bit<C::P>> = Vec::with_capacity(2 * n);
        own.resize(n - 1, Bit::C(false));
        if cin {
            own[n - 2] = Bit::C(true);
        }
        let mut carries: Vec<Bit<C::P>> = Vec::with_capacity(n);
        let mut out: Vec<Bit<C::P>> = Vec::with_capacity(N);
        for i in 0..N {
            for f in &plan.fas {
                let [x, y, w] = f.map(|j| if (j as usize) < n { &ops[j as usize][i] } else { &own[j as usize - n] });
                let xy = self.xor(x, y);
                let s = self.xor(&xy, w);
                if i < N - 1 {
                    let c = self.carry([x, y, w]);
                    carries.push(c);
                }
                own.push(s);
            }
            let fin = plan.fin.map(|j| if (j as usize) < n { &ops[j as usize][i] } else { &own[j as usize - n] });
            let [x, y, w] = self.by_degree(fin);
            let xy = self.xor(x, y);
            let s = self.xor(&xy, w);
            let z = self.settle(&s, out_word, i);
            if i < N - 1 {
                let c = if self.deg(&z).max(self.deg(x)) < self.deg(w) {
                    let zx = self.xor(&z, x);
                    let m = self.and(&xy, &zx);
                    self.xor(&m, y)
                } else {
                    self.carry([x, y, w])
                };
                carries.push(c);
            }
            out.push(z);
            own.clear();
            own.append(&mut carries);
        }
        out.try_into().ok().unwrap()
    }

    /// Bit `i` of a sum whose column XORs to `s`: committed, or checked against `out` and replaced by it.
    fn settle<const N: usize>(&mut self, s: &Bit<C::P>, out: Out<C::P, N>, i: usize) -> Bit<C::P> {
        match out {
            Out::Commit => self.lower(s),
            Out::Const(v) => {
                let k = (v >> i) & 1 == 1;
                self.assert_eq_const(s, k);
                Bit::C(k)
            }
            Out::Word(t) => {
                let diff = self.xor(s, &t[i]);
                self.assert_eq_const(&diff, false);
                t[i].clone()
            }
        }
    }

    /// Sum of `ops` (plus one if `cin`) mod 2^N, for words of 32 or 64 bits: as committed bits, or checked against
    /// `out`, which it returns.
    ///
    /// Constant words are folded. The words go into one carry-save tree if it stays within the degree budget.
    /// Otherwise those of lowest degree that fit are summed and committed, and the rest is added to that.
    pub fn sum<const N: usize>(&mut self, ops: &[&[Bit<C::P>; N]], mut cin: bool, out: Out<C::P, N>) -> [Bit<C::P>; N] {
        assert!(N == 32 || N == 64);
        let mask = u64::MAX >> (64 - N);
        let wdeg = |c: &Self, w: &[Bit<C::P>; N]| c.word_deg(w);
        let dz = match out {
            Out::Commit => 1,
            Out::Const(_) => 0,
            Out::Word(t) => self.word_deg(t),
        };
        assert!(dz as usize <= self.dmax);
        let mut k = 0u64;
        // Words made here: partial sums and lowered words. `vars` points into `ops` or, from `ops.len()` on, into `made`.
        let mut made: Vec<[Bit<C::P>; N]> = Vec::new();
        let mut vars: Vec<(u8, usize)> = Vec::new();
        for (j, op) in ops.iter().enumerate() {
            let d = wdeg(self, op);
            if d == 0 {
                k = k.wrapping_add(op.iter().enumerate().fold(0, |a, (i, b)| a | (matches!(b, Bit::C(true)) as u64) << i)) & mask;
            } else {
                vars.push((d, j));
            }
        }
        loop {
            // The carry-in needs a carry slot, which two words give.
            if cin && vars.len() + (k != 0) as usize <= 1 {
                (k, cin) = (k.wrapping_add(1) & mask, false);
            }
            vars.sort_by_key(|v| v.0);
            let kw: [Bit<C::P>; N] = self.wide_const(k);
            let has_k = k != 0 || vars.is_empty();
            let mut words: Vec<&[Bit<C::P>; N]> = Vec::with_capacity(vars.len() + 1);
            let mut degs: Vec<u8> = Vec::with_capacity(vars.len() + 1);
            if has_k {
                words.push(&kw);
                degs.push(0);
            }
            for &(d, j) in &vars {
                words.push(if j < ops.len() { ops[j] } else { &made[j - ops.len()] });
                degs.push(d);
            }
            if words.len() == 1 {
                let w = words[0];
                return std::array::from_fn(|i| self.settle(&w[i], out, i));
            }
            if let Some(plan) = self.plan(&degs, dz) {
                return self.sum_direct(&words, cin, out, &plan);
            }
            // The longest prefix that fits as a committed partial sum.
            let fit = (2..words.len()).rev().find_map(|n| self.plan(&degs[..n], 1).map(|p| (n, p)));
            let (drop, word) = match fit {
                Some((n, plan)) => {
                    let m = self.sum_direct(&words[..n], cin, Out::Commit, &plan);
                    (k, cin) = (0, false);
                    (n - has_k as usize, m)
                }
                // Not even two words fit: commit the bits of the word of highest degree.
                None => {
                    let low = self.lower_word(words[words.len() - 1]);
                    vars.rotate_right(1);
                    (1, low)
                }
            };
            vars.drain(..drop);
            vars.push((wdeg(self, &word).max(1), ops.len() + made.len()));
            made.push(word);
        }
    }
}

pub const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
pub const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

impl<C: Core> Ctx<C> {
    /// The largest degree that the bits of a word may have for `ops` to sum to it in one carry-save tree.
    fn target_degree(&mut self, ops: &[&Word<C::P>]) -> usize {
        let mut degs: Vec<u8> = ops.iter().map(|w| self.word_deg(w)).filter(|&d| d > 0).collect();
        degs.sort();
        let k = ops.iter().filter(|w| self.word_deg(w) == 0).fold(0u32, |a, w| a.wrapping_add(self.word_val(w)));
        if k != 0 || degs.is_empty() {
            degs.insert(0, 0);
        }
        if degs.len() < 2 {
            return self.dmax - 1;
        }
        (1..self.dmax).rev().find(|&g| self.plan(&degs, g as u8).is_some()).unwrap_or(1)
    }

    /// `t = rol(a + f + x + k, s) + e`, the step of RIPEMD-160, with `t` committed.
    ///
    /// Both sums cost 32 committed bits if their outputs are committed. Here only `t` is, as free bits, and the
    /// inner sum is checked against `ror(t - e, s)`. The difference `u = t - e` needs no committed word: its carry is
    /// `(e ^ c)(t ^ e) ^ c`, one degree more per bit, and is committed only when it reaches the degree that the
    /// inner sum can take as its output. A step then costs `32 + 31 / g` bits for that degree `g`.
    fn rmd_step(&mut self, a: &Word<C::P>, f: &Word<C::P>, x: &Word<C::P>, k: u32, s: usize, e: &Word<C::P>) -> Word<C::P> {
        let inner = self.word_val(a).wrapping_add(self.word_val(f)).wrapping_add(self.word_val(x)).wrapping_add(k);
        let t = self.input_word(inner.rotate_left(s as u32).wrapping_add(self.word_val(e)));
        let kw = self.word_const(k);
        let ops = [a, f, x, &kw];
        let g = self.target_degree(&ops);
        let mut c = Bit::C(false);
        let mut u: Vec<Bit<C::P>> = Vec::with_capacity(32);
        for i in 0..32 {
            let te = self.xor(&t[i], &e[i]);
            u.push(self.xor(&te, &c));
            if i < 31 {
                let ec = self.xor(&e[i], &c);
                let m = self.and(&ec, &te);
                c = self.xor(&m, &c);
                if self.deg(&c) > g {
                    c = self.commit(&c);
                }
            }
        }
        // u = rol(inner, s), so bit i of the inner sum is bit i + s of u.
        let inner: Word<C::P> = std::array::from_fn(|i| u[(i + s) % 32].clone());
        self.sum(&ops, false, Out::Word(&inner));
        t
    }
}

/// The 64 rounds of one SHA-256 compression from the state `st`; `block` holds 512 bits, big-endian, bit 7 of each
/// byte first. With `fin`, the state after the rounds is known and the last four rounds end in constraints
/// against it instead of committed words.
fn sha256_rounds<C: Core>(ctx: &mut Ctx<C>, st: &[Word<C::P>; 8], block: &[Bit<C::P>], fin: Option<[u32; 8]>) -> [Word<C::P>; 8] {
    // Word t, bit i (LSB = 0) is block bit 32t + (31 - i). Only the last 16 words are kept: word t is `w[t % 16]`.
    let mut w: Vec<Word<C::P>> = (0..16).map(|t| std::array::from_fn(|i| block[32 * t + 31 - i].clone())).collect();
    // a_64..a_61 = fin[0..4], e_64..e_61 = fin[4..8].
    let known = |t: usize, at: usize| match fin {
        Some(h) if t >= 61 => Out::Const(h[at + 64 - t] as u64),
        _ => Out::Commit,
    };
    let mut st = st.clone();
    for t in 0..64 {
        if t >= 16 {
            let s1 = ctx.sigma(&w[(t - 2) % 16], [17, 19, 10], true);
            let s0 = ctx.sigma(&w[(t - 15) % 16], [7, 18, 3], true);
            w[t % 16] = ctx.sum(&[&s1, &w[(t - 7) % 16], &s0, &w[t % 16]], false, Out::Commit);
        }
        let [a, b, c, d, e, f, g, h] = &st;
        let big_s1 = ctx.sigma(e, [6, 11, 25], false);
        let big_s0 = ctx.sigma(a, [2, 13, 22], false);
        // ch = g ^ e(f ^ g), maj = b ^ (a ^ b)(b ^ c)
        let ch: Word<C::P> = std::array::from_fn(|i| {
            let fg = ctx.xor(&f[i], &g[i]);
            let m = ctx.and(&e[i], &fg);
            ctx.xor(&g[i], &m)
        });
        let maj: Word<C::P> = std::array::from_fn(|i| {
            let ab = ctx.xor(&a[i], &b[i]);
            let bc = ctx.xor(&b[i], &c[i]);
            let m = ctx.and(&ab, &bc);
            ctx.xor(&b[i], &m)
        });
        let kw = ctx.word_const(K[t]);
        // e' = d + T1 and a' = T1 + T2 = e' - d + T2, with -d = !d + 1.
        let new_e = ctx.sum(&[d, h, &big_s1, &ch, &kw, &w[t % 16]], false, known(t + 1, 4));
        let nd: Word<C::P> = std::array::from_fn(|i| ctx.not(&d[i]));
        let new_a = ctx.sum(&[&new_e, &nd, &big_s0, &maj], true, known(t + 1, 0));
        st.rotate_right(1);
        st[0] = new_a;
        st[4] = new_e;
    }
    st
}

/// SHA-256 of a message given as bits (whole bytes, bit 7 first), over as many blocks as the padding needs.
///
/// With `known`, the digest is public: the words of the last feed-forward are checked against it, and if the
/// message fits in one block the last rounds are too. Otherwise the digest words are committed.
fn sha256<C: Core>(ctx: &mut Ctx<C>, mut bits: Vec<Bit<C::P>>, known: Option<&[u8; 32]>) -> [Word<C::P>; 8] {
    let len = bits.len() as u64;
    bits.push(Bit::C(true));
    while bits.len() % 512 != 448 {
        bits.push(Bit::C(false));
    }
    bits.extend((0..64).rev().map(|i| Bit::C((len >> i) & 1 == 1)));
    let known: Option<[u32; 8]> = known.map(|d| std::array::from_fn(|j| u32::from_be_bytes(d[4 * j..4 * j + 4].try_into().unwrap())));
    let n = bits.len() / 512;
    let mut h: [Word<C::P>; 8] = IV.map(|v| ctx.word_const(v));
    for (b, block) in bits.chunks(512).enumerate() {
        match known {
            // One block: the state after the rounds is the digest minus the IV.
            Some(d) if n == 1 => {
                sha256_rounds(ctx, &h, block, Some(std::array::from_fn(|j| d[j].wrapping_sub(IV[j]))));
                return d.map(|v| ctx.word_const(v));
            }
            _ => {
                let st = sha256_rounds(ctx, &h, block, None);
                h = std::array::from_fn(|j| {
                    let out = match known {
                        Some(d) if b == n - 1 => Out::Const(d[j] as u64),
                        _ => Out::Commit,
                    };
                    ctx.sum(&[&h[j], &st[j]], false, out)
                });
            }
        }
    }
    h
}

const RMD_IV: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
/// Per line (left, right): the round constants, then for each of the 80 steps the message word and the rotation.
const RMD_K: [[u32; 5]; 2] = [
    [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e],
    [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000],
];
const RMD_R: [[u8; 80]; 2] = [
    [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
        3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
        1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
        4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
    ],
    [
        5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
        6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
        15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
        8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
        12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
    ],
];
const RMD_S: [[u8; 80]; 2] = [
    [
        11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
        7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
        11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
        11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
        9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
    ],
    [
        8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
        9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
        9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
        15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
        8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
    ],
];

/// The boolean function of RIPEMD-160 number `n` (0 to 4) on one bit of each word.
fn rmd_f<C: Core>(ctx: &mut Ctx<C>, n: usize, x: &Bit<C::P>, y: &Bit<C::P>, z: &Bit<C::P>) -> Bit<C::P> {
    match n {
        // x ^ y ^ z
        0 => {
            let t = ctx.xor(x, y);
            ctx.xor(&t, z)
        }
        // (x & y) | (!x & z) = z ^ x(y ^ z)
        1 => {
            let yz = ctx.xor(y, z);
            let m = ctx.and(x, &yz);
            ctx.xor(z, &m)
        }
        // (x | !y) ^ z = !(!x & y) ^ z
        2 => {
            let nx = ctx.not(x);
            let m = ctx.and(&nx, y);
            let o = ctx.not(&m);
            ctx.xor(&o, z)
        }
        // (x & z) | (y & !z) = y ^ z(x ^ y)
        3 => {
            let xy = ctx.xor(x, y);
            let m = ctx.and(z, &xy);
            ctx.xor(y, &m)
        }
        // x ^ (y | !z) = x ^ !(!y & z)
        _ => {
            let ny = ctx.not(y);
            let m = ctx.and(&ny, z);
            let o = ctx.not(&m);
            ctx.xor(x, &o)
        }
    }
}

/// RIPEMD-160 of the 32-byte SHA-256 digest `digest` (its eight big-endian words), checked against `h160`.
/// One block: the digest, the padding and the length. Both lines run all 80 steps; nothing is known before the end.
fn ripemd160<C: Core>(ctx: &mut Ctx<C>, digest: &[Word<C::P>; 8], h160: &[u8; 20]) {
    // RIPEMD-160 reads its words little-endian: bit 8k + m of word i is bit m of byte k, bit 24 - 8k + m of the SHA word.
    let x: Vec<Word<C::P>> = (0..16)
        .map(|i| match i {
            0..8 => std::array::from_fn(|b| digest[i][24 - 8 * (b / 8) + b % 8].clone()),
            8 => ctx.word_const(0x80),
            14 => ctx.word_const(256),
            _ => ctx.word_const(0),
        })
        .collect();
    let lines: Vec<[Word<C::P>; 5]> = (0..2)
        .map(|line| {
            let mut st: [Word<C::P>; 5] = RMD_IV.map(|v| ctx.word_const(v));
            for j in 0..80 {
                let round = j / 16;
                let [a, b, c, d, e] = &st;
                let f: Word<C::P> = std::array::from_fn(|i| rmd_f(ctx, if line == 0 { round } else { 4 - round }, &b[i], &c[i], &d[i]));
                let t = ctx.rmd_step(a, &f, &x[RMD_R[line][j] as usize], RMD_K[line][round], RMD_S[line][j] as usize, e);
                st = [e.clone(), t, b.clone(), Ctx::<C>::rol(c, 10), d.clone()];
            }
            st
        })
        .collect();
    // h0' = h1 + c + d', h1' = h2 + d + e', h2' = h3 + e + a', h3' = h4 + a + b', h4' = h0 + b + c'.
    for j in 0..5 {
        let iv = ctx.word_const(RMD_IV[(j + 1) % 5]);
        let want = u32::from_le_bytes(h160[4 * j..4 * j + 4].try_into().unwrap());
        ctx.sum(&[&iv, &lines[0][(j + 2) % 5], &lines[1][(j + 3) % 5]], false, Out::Const(want as u64));
    }
}

/// The relation: the secret `wit` hashes to `target`. `wit` is ignored by the verifier backend, which passes nothing.
///
/// For the two relations on the key, `wit` is the key and has the public length `len`: 33 bytes with prefix 02 or
/// 03, or 65 with prefix 04. The prefix is part of the relation: its fixed bits are constants.
/// For [`Target::Ripemd160`], `wit` is the 32-byte SHA-256 digest of the key and `len` is zero.
pub fn pubkey_relation<C: Core>(ctx: &mut Ctx<C>, wit: &[u8], len: usize, target: &Target) {
    assert!(crate::pubkey::is_valid_statement_len(target.relation(), len));
    if let Some(key) = crate::bip32::ChildKey::of(target) {
        crate::bip32::relation(ctx, wit, &key, target.relation() == crate::pubkey::Relation::Bip32Midstate);
        return;
    }
    if let Some(key) = crate::bip32::HardenedKey::of(target) {
        crate::bip32::hardened_relation(ctx, wit, &key, target.relation() == crate::pubkey::Relation::Bip32HardenedMidstate);
        return;
    }
    if let Target::MasterDigest(k) = target {
        crate::bip32::master_relation(ctx, wit, k);
        return;
    }
    if let Target::PrivKey(h) = target {
        let bits = crate::ec::public_key_bits(ctx, wit, len);
        let digest = sha256(ctx, bits, None);
        ripemd160(ctx, &digest, h);
        return;
    }
    let n = if len == 0 { 32 } else { len };
    let mut bits: Vec<Bit<C::P>> = Vec::with_capacity(8 * n);
    for j in 0..n {
        for bit in (0..8).rev() {
            let fixed = match (j, len) {
                (0, 33) => (bit > 0).then_some(bit == 1),
                (0, 65) => Some(bit == 2),
                _ => None,
            };
            bits.push(match fixed {
                Some(b) => Bit::C(b),
                None => Bit::V(ctx.core.input(wit.get(j).is_some_and(|m| (m >> bit) & 1 == 1))),
            });
        }
    }
    match target {
        Target::Sha256(d) => {
            sha256(ctx, bits, Some(d));
        }
        Target::Hash160(h) => {
            let digest = sha256(ctx, bits, None);
            ripemd160(ctx, &digest, h);
        }
        // The digest as SHA-256 writes it: big-endian words, so bit i of word j is bit 32j + 31 - i.
        Target::Ripemd160(h) => {
            let digest: [Word<C::P>; 8] = std::array::from_fn(|j| std::array::from_fn(|i| bits[32 * j + 31 - i].clone()));
            ripemd160(ctx, &digest, h);
        }
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plain values with degrees; checks that no wire or constraint exceeds the budget.
    struct Plain {
        dmax: usize,
        inputs: usize,
        commits: usize,
        ok: bool,
    }
    impl Core for Plain {
        type P = (usize, bool);
        fn deg(&self, p: &Self::P) -> usize { p.0 }
        fn xor(&mut self, a: &Self::P, b: &Self::P) -> Self::P { (a.0.max(b.0), a.1 ^ b.1) }
        fn not(&mut self, a: &Self::P) -> Self::P { (a.0, !a.1) }
        fn mul(&mut self, a: &Self::P, b: &Self::P) -> Self::P {
            assert!(a.0 + b.0 <= self.dmax, "product of degree {} at budget {}", a.0 + b.0, self.dmax);
            (a.0 + b.0, a.1 & b.1)
        }
        fn input(&mut self, val: bool) -> Self::P {
            self.inputs += 1;
            (1, val)
        }
        fn commit(&mut self, a: &Self::P) -> Self::P {
            assert!(a.0 <= self.dmax);
            self.commits += 1;
            (1, a.1)
        }
        fn assert_zero(&mut self, a: &Self::P) {
            assert!(a.0 <= self.dmax);
            self.ok &= !a.1;
        }
        fn fail(&mut self) { self.ok = false; }
        fn val(&self, a: &Self::P) -> bool { a.1 }
    }

    fn value(w: &Word<(usize, bool)>) -> u32 {
        w.iter().enumerate().fold(0, |a, (i, b)| a | (matches!(b, Bit::C(true) | Bit::V((_, true))) as u32) << i)
    }

    /// Sums of words of mixed degrees and constants equal the integer sum mod 2^32 at every degree budget,
    /// and a wrong known output breaks a constraint.
    #[test]
    fn sum_matches_integers() {
        let mut state = 0x243f_6a88_85a3_08d3u64;
        let mut rnd = move || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 32) as u32
        };
        for dmax in 2..=10 {
            for trial in 0..300 {
                let mut ctx = Ctx::new(Plain { dmax, inputs: 0, commits: 0, ok: true }, dmax);
                let n = 1 + rnd() as usize % 7;
                let (mut words, mut total) = (Vec::new(), 0u32);
                for _ in 0..n {
                    let (v, kind) = (rnd(), rnd() % 6);
                    // A constant, a word of degree 1 to 3, or one with constant bits in it.
                    let d = 1 + (rnd() as usize % 3).min(dmax - 1);
                    let mask = if kind == 5 { rnd() } else { 0 };
                    let w: Word<(usize, bool)> = std::array::from_fn(|i| {
                        let b = (v >> i) & 1 == 1;
                        if kind == 0 || (mask >> i) & 1 == 1 { Bit::C(b) } else { Bit::V((d, b)) }
                    });
                    total = total.wrapping_add(v);
                    words.push(w);
                }
                let cin = rnd() % 2 == 1;
                total = total.wrapping_add(cin as u32);
                let refs: Vec<&Word<_>> = words.iter().collect();
                match trial % 3 {
                    0 => {
                        let z = ctx.sum(&refs, cin, Out::Commit);
                        assert_eq!(value(&z), total, "dmax {dmax}, {n} words");
                        assert!(z.iter().all(|b| ctx.deg(b) <= 1));
                        assert!(ctx.core.ok);
                    }
                    1 => {
                        ctx.sum(&refs, cin, Out::Const(total as u64));
                        assert!(ctx.core.ok);
                    }
                    _ => {
                        ctx.sum(&refs, cin, Out::Const((total ^ 1 << (rnd() % 32)) as u64));
                        assert!(!ctx.core.ok, "dmax {dmax}: a wrong sum passed");
                    }
                }
            }
        }
    }

    /// The trees reach the degrees that an exhaustive search over carry-save trees gives.
    #[test]
    fn plans_are_tight() {
        // Operand degrees, and the least budget at which they fit in one tree with a committed output.
        for (degs, need) in [(&[1u8, 1][..], 2), (&[1, 1, 1], 3), (&[1, 1, 1, 1], 5), (&[1, 1, 1, 2], 6), (&[0, 1, 1, 1, 1], 6), (&[1, 1, 1, 1, 2], 8), (&[0, 1, 1, 1, 1, 2], 10)] {
            for dmax in 2..=10 {
                let mut ctx = Ctx::new(Plain { dmax, inputs: 0, commits: 0, ok: true }, dmax);
                assert_eq!(ctx.plan(degs, 1).is_some(), dmax >= need, "{degs:?} at budget {dmax}");
            }
        }
    }

    fn count(dmax: usize, len: usize, relation: crate::Relation) -> usize {
        let mut ctx = Ctx::new(Plain { dmax, inputs: 0, commits: 0, ok: true }, dmax);
        let pk = crate::pubkey::test_pubkey(len, 1);
        let (wit, len) = crate::pubkey::witness_of(relation, &pk);
        pubkey_relation(&mut ctx, &wit, len, &Target::of(relation, &pk));
        assert!(ctx.core.ok);
        ctx.core.inputs + ctx.core.commits
    }

    /// Committed bits of each relation, and no wire above the degree budget at any budget.
    #[test]
    fn committed_bits() {
        use crate::Relation::*;
        for dmax in 2..=10 {
            for len in [33, 65] {
                count(dmax, len, Sha256);
                count(dmax, len, Hash160);
                count(dmax, len, Ripemd160);
            }
        }
        // One SHA-256 block costs the key, plus per round: the schedule word, the two new state words and,
        // below degree 10, one partial sum.
        assert!(count(6, 33, Sha256) <= 7400, "{}", count(6, 33, Sha256));
        assert!(count(10, 33, Sha256) <= 5650, "{}", count(10, 33, Sha256));
        // A RIPEMD-160 step costs its output word and a few carries.
        assert!(count(6, 33, Hash160) <= 15900, "{}", count(6, 33, Hash160));
        assert!(count(10, 33, Hash160) <= 12600, "{}", count(10, 33, Hash160));
        // RIPEMD-160 alone: the 256 bits of the digest and one block, the same for both key lengths.
        assert!(count(6, 33, Ripemd160) <= 7200, "{}", count(6, 33, Ripemd160));
        assert!(count(10, 33, Ripemd160) <= 6100, "{}", count(10, 33, Ripemd160));
        assert_eq!(count(6, 33, Ripemd160), count(6, 65, Ripemd160));
    }

    #[test]
    #[ignore]
    fn print_counts() {
        use crate::Relation::*;
        for dmax in 2..=10 {
            println!("dmax {dmax}: sha 33 {} 65 {}  hash160 33 {} 65 {}", count(dmax, 33, Sha256), count(dmax, 65, Sha256), count(dmax, 33, Hash160), count(dmax, 65, Hash160));
            println!("        ripemd {}", count(dmax, 33, Ripemd160));
        }
    }
}
