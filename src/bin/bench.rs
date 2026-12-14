//! Benchmark of the VOLE-in-the-head public key prover.
//!
//! Usage: `bench [runs] [hash160|sha256|ripemd160|privkey] [compressed|uncompressed] [tau,dmax[,w_grind[,t_open]] ...]`
//! With no relation or key form: the three relations on the public key, each with a 33-byte and a 65-byte key
//! (the RIPEMD-160 relation once: its circuit does not depend on the key). The relation on the private key,
//! whose proofs are some fifty times larger, runs only when `privkey` is given.
//! With no configuration: tau in {22, 16, 11, 10, 8, 7, 6} at degree 6, plus the degree-2
//! circuit at tau 16 for reference. Missing `w_grind` and `t_open` come from [`Params::with_tau`].
//! tau = 5 and tau = 4 take much longer: ask for them with `bench 3 5,6` and `bench 1 4,6`.

use std::time::{Duration, Instant};

use voleith_pq_recovery::pubkey::{GENERATOR, GENERATOR_UNCOMPRESSED};
use voleith_pq_recovery::{layout, prove, prove_privkey, verify, Params, Relation};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let runs: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(11);
    let has = |s: &str| args.iter().any(|a| a == s);
    let relations: Vec<Relation> = [(Relation::Hash160, "hash160"), (Relation::Sha256, "sha256"), (Relation::Ripemd160, "ripemd160"), (Relation::PrivKey, "privkey")]
        .into_iter()
        .filter(|(r, name)| has(name) || (*r != Relation::PrivKey && !(has("hash160") || has("sha256") || has("ripemd160") || has("privkey"))))
        .map(|(r, _)| r)
        .collect();
    let keys: Vec<&[u8]> = [(&GENERATOR[..], "compressed"), (&GENERATOR_UNCOMPRESSED[..], "uncompressed")]
        .into_iter()
        .filter(|(_, name)| has(name) || !(has("compressed") || has("uncompressed")))
        .map(|(k, _)| k)
        .collect();
    let mut cfgs: Vec<Params> = args
        .iter()
        .skip(2)
        .filter(|s| s.contains(','))
        .filter_map(|s| {
            let v: Vec<usize> = s.split(',').filter_map(|x| x.parse().ok()).collect();
            let tuned = Params::with_tau(*v.first()?);
            let w_grind = v.get(2).copied().unwrap_or(tuned.map_or(Params::W_GRIND, |q| q.w_grind));
            let tuned = tuned.filter(|q| q.w_grind == w_grind);
            let t_open = v.get(3).copied().unwrap_or(tuned.map_or(128 - w_grind.min(128), |q| q.t_open));
            let p = (2..=4)
                .contains(&v.len())
                .then(|| Params { tau: v[0], w_grind, t_open, dmax: v[1], crt: Params::crt_supported(v[0], w_grind) });
            match p {
                Some(p) if p.is_valid() => Some(p),
                _ => {
                    eprintln!("ignoring unsupported configuration {s}");
                    None
                }
            }
        })
        .collect();
    if cfgs.is_empty() {
        cfgs = Params::TAUS.iter().filter(|&&t| t >= 6).filter_map(|&t| Params::with_tau(t)).collect();
        cfgs.push(Params { tau: 16, dmax: 2, ..Params::FAST });
    }
    let msg = [0x42u8; 32];
    // The private key of the fourth relation; the tables of its circuit are built before anything is timed.
    let sk: [u8; 32] = *blake3::hash(b"voleith-pq-recovery bench key").as_bytes();
    if relations.contains(&Relation::PrivKey) {
        let t = Instant::now();
        voleith_pq_recovery::ec::tables();
        println!("secp256k1 tables built in {:.0?}", t.elapsed());
    }
    println!("threads: {}", rayon::current_num_threads());
    println!("times are medians of {runs} runs after one warm-up; FAEST-128-style parameters, about 125-bit soundness");
    for relation in relations {
        for pk in keys.iter().take(if relation == Relation::Ripemd160 { 1 } else { 2 }) {
            println!();
            match relation {
                Relation::Hash160 => println!("### RIPEMD160(SHA256(pk)), {}-byte key", pk.len()),
                Relation::Sha256 => println!("### SHA256(pk), {}-byte key", pk.len()),
                Relation::Ripemd160 => println!("### RIPEMD160(d), d = SHA256(pk) secret"),
                Relation::PrivKey => println!("### RIPEMD160(SHA256(x * G)), x secret, {}-byte key", pk.len()),
            }
            println!();
            println!("| vectors | leaves per vector | degree | committed bits | constraints | prove | verify | proof size |");
            println!("|---|---|---|---|---|---|---|---|");
            let mut statement = None;
            for p in &cfgs {
                let (mut pt, mut vt, mut size) = (vec![], vec![], 0);
                for _ in 0..=runs {
                    let t = Instant::now();
                    let (st, pf) = match relation {
                        Relation::PrivKey => prove_privkey(p, &sk, pk.len() == 33, &msg).unwrap(),
                        _ => prove(p, relation, pk, &msg).unwrap(),
                    };
                    pt.push(t.elapsed());
                    statement = Some(st);
                    size = pf.to_bytes().len();
                    let t = Instant::now();
                    assert!(verify(p, &st, &pf));
                    vt.push(t.elapsed());
                }
                let st = statement.unwrap();
                let lay = layout(p, st.pk_len, &st.target);
                let k = p.max_tree_depth();
                println!(
                    "| {} | 2^{k} | {} | {} | {} | {:.1?} | {:.1?} | {:.1} KiB |",
                    p.tau, p.dmax, lay.l, lay.n_constraints,
                    median(pt[1..].to_vec()), median(vt[1..].to_vec()), size as f64 / 1024.0
                );
            }
            println!();
            println!("statement: hash {} bound to digest {}", hex(statement.unwrap().target.bytes()), hex(&msg));
        }
    }
}
