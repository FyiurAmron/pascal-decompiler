#![cfg(not(feature = "python"))]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use tpdecomp_rs::s6::MInsn;
use tpdecomp_rs::{exe, helpers, m1, mz, s1a, s5};

#[path = "native_corpus/inputs.rs"]
mod inputs;
#[path = "support/match_value.rs"]
mod match_value;
#[path = "support/matcher_shapes.rs"]
#[allow(dead_code)]
mod matcher_shapes;
#[path = "native_corpus/sweep.rs"]
#[allow(dead_code, unused_imports, unused_macros)]
mod sweep;
use match_value::{List, SweepValue, Tuple};
use sweep::{helper_names, positions, Fixture};

fn references() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| {
        let raw = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(
            include_bytes!("fixtures/remaining-sweeps.txt.zlib"), 8 * 1024 * 1024,
        ).unwrap();
        String::from_utf8(raw).unwrap()
    })
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| Fixture::from_reference(references()))
}

fn dense(insns: &[MInsn], _: &impl Sized) -> impl Iterator<Item = i64> {
    positions(insns.len()).map(|pos| pos as i64)
}

macro_rules! corpus_sweeps {
    ($minimum:literal, $config:expr, $cases:expr; $($name:ident => $matcher:expr),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                fixture().check_indexed(stringify!($name), $minimum, $config, $cases, $matcher);
            }
        )+
    };
}

fn no_config(_: &[MInsn]) -> Vec<(&'static str, ())> {
    vec![("-", ())]
}

fn unique_mnemonics(insns: &[MInsn], _: &()) -> BTreeSet<String> {
    insns.iter().map(|insn| insn.mnemonic.clone()).collect()
}

fn unique_operands(insns: &[MInsn], _: &()) -> BTreeSet<String> {
    insns.iter().map(|insn| insn.op_str.clone()).collect()
}

corpus_sweeps!(100, no_config, unique_mnemonics;
    bare_string_mnemonic_sweep => |_, text: String, _| s1a::bare_string_mnemonic(&text),
);
corpus_sweeps!(1000, no_config, unique_operands;
    strip_bare_ptr_sweep => |_, text: String, _| s1a::strip_bare_ptr(&text),
);

corpus_sweeps!(10000, no_config, dense;
    val_store_sweep => |insns, pos, _| s1a::val_store(insns, pos).map(|(dest, count)| {
        let stores = insns[pos as usize..(pos + count) as usize].iter()
            .map(|insn| (insn.addr, insn.raw.clone())).collect();
        (dest, List(stores))
    }),
    long_const_assign_sweep => |insns, pos, _| s1a::long_const_assign(insns, pos),
    or_ands_chain_sweep => |insns, pos, _| s1a::or_ands_chain(insns, pos, None)
        .map(|(tests, body, end, len)| (List(tests.into_iter().map(List).collect()), body, end, len)),
    data_symbol_text_sweep => |insns, pos, _| {
        let insn = &insns[pos as usize];
        let mut symbols = HashMap::new();
        if let Some([lo, hi]) = insn.raw.last_chunk::<2>() {
            let site = insn.end() - 2;
            let offset = u16::from_le_bytes([*lo, *hi]);
            symbols.insert(site, i64::from(offset));
            symbols.insert(site - 1, i64::from(offset.wrapping_add(1)));
        }
        let names = symbols.values().map(|&offset| (offset, format!("S{offset:X}"))).collect();
        s1a::data_symbol_text(insn, &insn.text(), &symbols, &names)
    },
);

fn read_settings(insns: &[MInsn], other: &str) -> Vec<(&'static str, (HashMap<i64, String>, Vec<String>))> {
    [("one", vec!["text_read_str"]), ("two", vec!["text_read_str", other])].into_iter()
        .map(|(label, names)| (label, (helper_names(insns, &names), names.into_iter().map(String::from).collect())))
        .collect()
}

corpus_sweeps!(10000, |v| read_settings(v, "text_readln"), dense;
    read_frame_array_call_sweep => |v, p, (helpers, names)| s1a::read_frame_array_call(v, p, helpers, names),
);
corpus_sweeps!(10000, |v| read_settings(v, "io_check"), dense;
    read_local_call_sweep => |v, p, (helpers, names)| s1a::read_local_call(v, p, helpers, names),
);

#[test]
fn read_local_wrappers_sweep() {
    fixture().check_indexed("read_local_wrappers_sweep", 10000, |insns| {
        let helpers = helper_names(insns, &["text_read_str", "text_readln", "text_write_close", "io_check"]);
        vec![("read_str_local_call", (false, helpers.clone())), ("readln_local_call", (true, helpers))]
    }, dense, |insns, pos, (readln, helpers)| {
        if *readln {
            s1a::readln_local_call(insns, pos, helpers)
        } else {
            s1a::read_str_local_call(insns, pos, helpers)
        }
    });
}

struct Branches {
    by_addr: HashMap<i64, i64>,
    labels: HashSet<i64>,
    jumpers: HashMap<i64, Vec<i64>>,
}

fn branches(insns: &[MInsn]) -> Vec<(&'static str, Branches)> {
    let by_addr = insns.iter().enumerate().map(|(pos, insn)| (insn.addr, pos as i64)).collect();
    let mut jumpers: HashMap<_, Vec<_>> = HashMap::new();
    for insn in insns.iter().filter(|insn| insn.mnemonic != "call") {
        if let Some(target) = insn.branch_target {
            jumpers.entry(target).or_default().push(insn.addr);
        }
    }
    let labels = jumpers.keys().copied().collect();
    vec![("-", Branches { by_addr, labels, jumpers })]
}

#[test]
fn check_then_body_sample() {
    fixture().check_indexed("check_then_body_sample", 500, branches, |insns, _| {
        positions(insns.len()).step_by(47).filter(|pos| pos + 5 < insns.len())
            .flat_map(|pos| [3, 5].into_iter()
                .flat_map(move |step| [false, true].into_iter().map(move |ok| (pos, step, ok))))
            .collect::<Vec<_>>()
    }, |insns, (pos, offset, ok), branch| {
        s1a::check_then_body(
            insns, pos as i64, 2, insns[pos + offset].addr, insns[pos + 5].addr,
            &branch.by_addr, &branch.labels, &branch.jumpers, ok, ok,
        )
    });
}

#[test]
fn check_then_else_body_sample() {
    fixture().check_indexed("check_then_else_body_sample", 500, branches, |insns, _| {
        positions(insns.len()).step_by(47).filter(|pos| pos + 6 < insns.len())
            .flat_map(|pos| [false, true].into_iter().map(move |ok| (pos, ok)))
            .collect::<Vec<_>>()
    }, |insns, (pos, ok), branch| {
        s1a::check_then_else_body(
            insns, pos as i64, 2, insns[pos + 4].addr, insns[pos + 6].addr,
            &branch.by_addr, &branch.labels, &branch.jumpers, ok,
        )
    });
}

fn starts(insns: &[MInsn]) -> HashSet<i64> {
    insns.iter().filter_map(|insn| insn.branch_target).collect()
}

struct Calls {
    starts: HashSet<i64>,
    returns: HashMap<i64, i64>,
    helpers: HashMap<i64, String>,
}

fn calls(insns: &[MInsn], helper: Option<&str>) -> Vec<(&'static str, Calls)> {
    let starts = starts(insns);
    let returns = starts.iter().map(|&target| (target, 4 * (target.rem_euclid(3) + 1))).collect();
    let helpers = helper.map_or_else(HashMap::new, |helper| helper_names(insns, &[helper]));
    vec![("-", Calls { starts, returns, helpers })]
}

corpus_sweeps!(10000, |v| calls(v, None), dense;
    str_expr_calldef_sweep => |v, pos, c| s1a::str_expr_calldef(v, pos, &c.starts, &c.returns, &c.helpers, None)
        .map(|(temp, target, args, len)| (temp, target, List(args), len)),
);
corpus_sweeps!(10000, |v| calls(v, Some("str_append")), dense;
    str_expr_append_calldef_sweep => |v, pos, c| s1a::str_expr_append_calldef(v, pos, &c.starts, &c.returns, &c.helpers, None)
        .map(|((tag, target, args), len)| ((tag, target, List(args)), len)),
);
corpus_sweeps!(10000, |v| calls(v, Some("str_eq")), dense;
    str_callres_cmp_sweep => |v, pos, c| s1a::str_callres_cmp(v, pos, &c.starts, &c.returns, &c.helpers, None)
        .map(|(left, temp, target, args, call_pos, jump, len, op)| (
            matcher_shapes::operand_pair(left), temp, target, List(args), call_pos, jump, len, op,
        )),
);

fn scopes(_: &[MInsn], _: &()) -> [Option<String>; 3] {
    [None, Some("u1".into()), Some("main".into())]
}

fn unordered<T: SweepValue>(items: impl IntoIterator<Item = T>) -> Unordered {
    let mut entries = items.into_iter().map(|item| {
        let mut text = String::new();
        item.encode(&mut text);
        text
    }).collect::<Vec<_>>();
    entries.sort_unstable();
    Unordered(entries)
}

struct Unordered(Vec<String>);

impl SweepValue for Unordered {
    fn encode(&self, output: &mut String) {
        output.push('[');
        output.push_str(&self.0.join(","));
        output.push(']');
    }
}

corpus_sweeps!(8, no_config, scopes;
    sweep_table_uses_sweep => |v, scope, _| List(s1a::sweep_table_uses(v, scope)),
    sweep_table_bounds_sweep => |v, scope, _| unordered(s1a::sweep_table_bounds(v, scope)),
    sweep_byte_uses_sweep => |v, scope, _| List(s1a::sweep_byte_uses(v, scope)),
);

corpus_sweeps!(10000, |v| vec![("-", helper_names(v, &[
    "str_copy", "str_copy_fn", "str_append", "str_insert", "str_of_char", "str_upcase",
]))], dense;
    str_expr_chain_sweep => |v, pos, helpers| s1a::str_expr_chain(v, pos, helpers, None, None, None)
        .map(|(temp, parts, dest, maxlen, len)| {
            let (kind, value) = matcher_shapes::tail_destination(dest);
            (temp, List(parts), kind, value, maxlen, len)
        }),
);

fn string_comparisons(insns: &[MInsn]) -> Vec<(&'static str, (HashMap<i64, String>, bool))> {
    let names = helper_names(insns, &["str_eq"]);
    vec![("false", (names.clone(), false)), ("true", (names, true))]
}

corpus_sweeps!(10000, string_comparisons, dense;
    str_eq_cmp_sweep => |v, pos, (helpers, local)| s1a::str_eq_cmp(v, pos, helpers, *local, None),
    or_chain_sweep => |v, pos, (helpers, local)| s1a::or_chain(v, pos, helpers, *local)
        .map(|(tests, body, end, len)| (List(tests), body, end, len)),
);

corpus_sweeps!(10000, no_config, |v, _| {
    let len = v.len();
    positions(len).flat_map(move |pos| (1..=8).map(move |width| (pos, (pos + width).min(len))))
};
    computed_value_sweep => |v, (pos, end), _| s1a::computed_value(&v[pos..end]),
);

#[test]
fn trivial_call_sweep() {
    fixture().check_indexed("trivial_call_sweep", 10000, |insns| {
        let offsets: BTreeSet<_> = insns.iter().filter_map(|insn| insn.far_call.map(|(_, off)| off)).collect();
        let segments: BTreeSet<_> = insns.iter().filter_map(|insn| insn.far_call.map(|(seg, _)| seg)).collect();
        let entries: HashMap<_, _> = segments.iter().map(|&seg| {
            (seg, offsets.iter().map(|&offset| (offset, format!("R{offset:x}"))).collect())
        }).collect();
        let signatures: HashMap<_, _> = segments.iter().map(|&seg| {
            (seg, offsets.iter().enumerate().map(|(pos, &offset)| (offset, ((pos % 2) as i64, None))).collect())
        }).collect();
        vec![("false", (false, entries.clone(), signatures.clone())), ("true", (true, entries, signatures))]
    }, dense, |insns, pos, (custom, entries, signatures)| {
        s1a::trivial_call(insns, pos, entries, signatures, *custom)
            .map(|(name, args, len)| (name, Tuple(args), len))
    });
}

#[test]
fn if_cond_text_sweep() {
    type NumCond = (String, i64, i64, bool, i64, String, i64, i64);

    fixture().check_indexed("if_cond_text_sweep", 100, |_| vec![("plain", ""), ("qualified", "U.")], |v, _| {
        let actual: Vec<_> = positions(v.len())
            .filter_map(|pos| s1a::num_cond(v, pos as i64, false).map(|hit| (pos as i64, hit)))
            .collect();
        let game = fixture().image_name(v);
        if let Some(expected) = fixture().live_input::<Vec<(i64, NumCond)>>(&format!("if-cond/{game}")) {
            assert_eq!(actual, expected, "if_cond_text_sweep: condition inputs");
            expected
        } else {
            actual
        }
    }, |_, (pos, hit), prefix| {
        const KINDS: [&str; 7] = ["word", "integer", "byte", "shortint", "string", "char", "longint"];
        let names = [hit.1, hit.2].into_iter().map(|addr| {
            (addr, (format!("V{addr:x}"), KINDS[addr.rem_euclid(7) as usize].into()))
        }).collect();
        let text = s1a::if_cond_text(hit.clone(), &names, prefix);
        (pos, hit, text)
    });
}

corpus_sweeps!(10000, |v| vec![("-", helper_names(v, &["ioresult"]))], dense;
    long_expr_chain_sweep => |v, pos, helpers| s1a::long_expr_chain(v, pos, helpers, None),
);

#[test]
fn write_stmt_sweep() {
    fixture().check_indexed("write_stmt_sweep", 10000, |v| {
        let helpers = helper_names(v, &[
            "text_write_long", "text_write_str", "text_write_char", "text_write_close", "text_writeln",
            "io_check", "int_to_real", "real_mul", "real_trunc", "random_limit", "long_mul", "str_copy_fn",
        ]);
        let starts = starts(v);
        let returns: HashMap<_, _> = starts.iter().map(|&target| (target, 4)).collect();
        vec![("dense", (helpers.clone(), None, None)), ("sparse", (helpers, Some(starts), Some(returns)))]
    }, |v, (_, starts, _)| {
        positions(v.len()).step_by(if starts.is_some() { 89 } else { 1 }).map(|pos| pos as i64)
    }, |v, pos, (helpers, starts, returns)| {
        s1a::write_stmt(v, pos, helpers, starts.as_ref(), returns.as_ref(), None, None)
            .map(|(file, groups, writeln, len)| (file, Tuple(groups), writeln, len))
    });
}

corpus_sweeps!(10000, no_config, |v, _| {
    positions(v.len()).flat_map(|pos| {
        let exact = v[pos..(pos + 3).min(v.len())].iter().map(|insn| insn.raw.len() as i64).sum();
        [0, 1, exact].map(|count| (pos as i64, count))
    }).collect::<Vec<_>>()
};
    m1_adv_chain_sweep => |v, (pos, count), _| m1::adv_chain(v, pos, count),
);

fn prefixes(v: &[MInsn], _: &impl Sized) -> impl Iterator<Item = usize> {
    (0..=v.len()).step_by((v.len() / 40).max(1)).chain([v.len()])
}

fn ds_sites(v: &[MInsn], end: usize) -> Vec<(i64, i64)> {
    let actual = s5::collect_ds_refs(&v[..end]).2;
    let game = fixture().image_name(v);
    if let Some(expected) = fixture().live_input(&format!("s5-sites/{game}/{end}")) {
        assert_eq!(actual, expected, "{game}[:{end}]: S5 DS sites");
        expected
    } else {
        actual
    }
}

corpus_sweeps!(100, no_config, prefixes;
    s5_native_file_io => |v, end, _| s5::native_file_io(&v[..end]),
    s5_collect_ds_refs => |v, end, _| {
        let (words, bytes, sites) = s5::collect_ds_refs(&v[..end]);
        (unordered(words), unordered(bytes), List(sites))
    },
    s5_longint_pairs => |v, end, _| unordered(s5::longint_pairs(&v[..end]).into_iter().map(|(pair, bits)| {
        let kinds = [(s5::LONGINT_PUSH, "push"), (s5::LONGINT_LOAD, "load")];
        assert_eq!(bits & !(s5::LONGINT_PUSH | s5::LONGINT_LOAD), 0);
        (pair, unordered(kinds.into_iter().filter_map(|(bit, kind)| (bits & bit != 0).then_some(kind))))
    })),
    s5_integer_refs => |v, end, _| unordered(s5::integer_refs(&v[..end])),
    s5_unsigned_word_refs => |v, end, _| unordered(s5::unsigned_word_refs(&v[..end])),
    s5_byte_kind_weights => |v, end, _| unordered(s5::byte_kind_weights(&v[..end])),
    s5_element_refs => |v, end, _| unordered(s5::element_refs(&[&v[..end]])),
    s5_classify_256 => |v, end, _| {
        let window = &v[..end];
        let sites = ds_sites(v, end);
        let result = s5::classify_256(window, &sites);
        (List(sites), unordered(result))
    },
    s5_shortstring_cmps => |v, end, _| {
        let window = &v[..end];
        let sites = ds_sites(v, end);
        let result = s5::shortstring_cmps(window, &sites);
        (List(sites), unordered(result))
    },
);

fn system_helpers(v: &[MInsn]) -> Vec<(&'static str, HashMap<i64, String>)> {
    type HelperMap = HashMap<i64, String>;
    static MAPS: OnceLock<HashMap<&str, HelperMap>> = OnceLock::new();
    let maps = MAPS.get_or_init(|| {
        [("BOMBKI", inputs::BOMBKI), ("OTCHLAN", inputs::OTCHLAN), ("DIGIWARR", inputs::DIGIWARR)]
            .into_iter().map(|(name, raw)| {
                let image = mz::parse_mz_bytes(raw).unwrap();
                let ranges: HashMap<_, _> = image.relocation_segment_ranges().into_iter().collect();
                let actual: HashMap<_, _> = exe::decode_main(&image).system_segment
                    .filter(|para| ranges.contains_key(para))
                    .map(|para| helpers::shape_offsets(&image.image[(para * 16) as usize..(ranges[&para] * 16) as usize])
                        .into_iter().map(|(offset, shape)| (offset, shape.name)).collect())
                    .unwrap_or_default();
                (name, actual)
            }).collect()
    });
    assert_eq!(maps.len(), 3);
    let game = fixture().image_name(v);
    let actual = &maps[game];
    let mut names: HashMap<i64, String> = fixture().live_input(&format!("s5-helpers/{game}")).unwrap_or_else(|| {
        references().lines().find_map(|line| line.strip_prefix(&format!("# {game} System ")))
            .unwrap().split_whitespace().map(|pair| {
                let (offset, name) = pair.split_once(':').unwrap();
                (offset.parse().unwrap(), name.to_owned())
            }).collect()
    });
    // Rust also recognizes these non-string helpers in the linked System.
    if game == "DIGIWARR" {
        for (at, name) in [(0xc94, "block_assign"), (0x1002, "set_init"),
            (0x1039, "set_range"), (0x108d, "set_mask")] {
            assert_eq!(names.entry(at).or_insert_with(|| name.into()), name);
        }
    }
    assert_eq!(&names, actual, "{game}: System helper inputs");
    vec![("-", names)]
}

corpus_sweeps!(100, system_helpers, prefixes;
    s5_string_caps_sweep => |v, end, names| unordered(s5::string_caps_sweep(&[v[..end].to_vec()], names)),
    s5_streq_sweep => |v, end, names| unordered(s5::streq_sweep(&[v[..end].to_vec()], names)),
);

corpus_sweeps!(100, no_config, |v, _| {
    (0..v.len()).step_by((v.len() / 200).max(1)).chain([v.len()])
};
    s5_site_is_string => |v, pos, _| s5::site_is_string(v, pos as i64),
);
