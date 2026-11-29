use std::collections::HashSet;

use indexmap::IndexMap;
use tpdecomp_rs::s1b::{Found, SpanCtx, VsinkVote};

use super::match_value::{self, SweepValue, Tuple};

impl<T: SweepValue> SweepValue for Vec<T> {
    fn encode(&self, output: &mut String) {
        match_value::sequence(self, ('[', ']'), output);
    }
}

impl<K: SweepValue, V: SweepValue> SweepValue for IndexMap<K, V> {
    fn encode(&self, output: &mut String) {
        output.push('[');
        for (index, (key, value)) in self.iter().enumerate() {
            if index != 0 {
                output.push(',');
            }
            (key, value).encode(output);
        }
        output.push(']');
    }
}

impl<T: SweepValue> SweepValue for HashSet<T> {
    fn encode(&self, output: &mut String) {
        let mut items = self.iter().map(encoded).collect::<Vec<_>>();
        items.sort_unstable();
        output.push('[');
        output.push_str(&items.join(","));
        output.push(']');
    }
}

impl SweepValue for Found {
    fn encode(&self, output: &mut String) {
        let cases: IndexMap<_, _> = self.cases.iter()
            .map(|(&addr, (start, end, header, arms, other))| {
                (addr, (*start, *end, header, Tuple(arms.clone()), *other))
            }).collect();
        (
            &self.flats, &self.conds, &self.elses, &self.ors, &self.repeats,
            &self.gotos, &self.fors, cases, &self.eof_targets, &self.dropped,
            &self.order, &self.pool, &self.crossed,
        ).encode(output);
    }
}

impl SweepValue for VsinkVote {
    fn encode(&self, output: &mut String) {
        match self {
            Self::Var(off, kind) => ("var", *off, kind.as_str()).encode(output),
            Self::Slot(seg, target, slot, kind, actual) => {
                ("slot", *seg, *target, *slot, kind.as_str(), *actual).encode(output);
            }
        }
    }
}

pub fn encoded(value: &impl SweepValue) -> String {
    let mut result = String::new();
    value.encode(&mut result);
    result
}

pub fn sinks(ctx: &SpanCtx) -> impl SweepValue + '_ {
    (
        &ctx.frame_ws, &ctx.param_temps, &ctx.chain_temps,
        &ctx.vrelax, &ctx.vsink, &ctx.i_minus, ctx.allow_for,
    )
}
