//! Choose for each body whether the rows or the word scan go first.

use crate::s1b::SpanCtx;
use crate::s6::MInsn;

/// Instructions left as assembly, jumps, elements of untyped views, and
/// parentheses with conditions. Less is better.
pub(crate) type Cost = [usize; 4];

/// Add the cost of a line of source.
///
/// A cast does not count: it can hold the type that the code needs, and the
/// passes over the finished source remove it where it does not.
pub(crate) fn add_line(cost: &mut Cost, line: &str) {
    const CASTS: [&str; 7] = ["Integer(", "Word(", "Byte(", "ShortInt(", "LongInt(", "Char(", "Boolean("];
    let casts = CASTS.iter().flat_map(|cast| line.match_indices(cast))
        .filter(|(at, _)| !line[..*at].ends_with(|letter: char| letter.is_ascii_alphanumeric() || letter == '_'))
        .count();
    let test = line.trim_start();
    cost[1] += line.matches("goto ").count();
    cost[2] += line.matches(".A[").count();
    // Joining two conditions costs a pair of parentheses for each, and nesting
    // the rest of a routine is worse than leaving it early.
    let nests = (test.starts_with("if ") && !line.ends_with(" then Exit;")) || test.starts_with("case ");
    cost[3] += line.matches('(').count() - casts + if nests { 3 } else { usize::from(test.starts_with("if ")) };
}

/// Convert a body with `run` in both orders and return the better result.
///
/// `rate` tells whether the temporaries of a result fit the frame, and what
/// its text costs, or nothing if the run failed. The order of the profile,
/// `CompilerProfile::scan_before_rows`, wins a tie.
pub(crate) fn choose<T>(
    insns: Vec<MInsn>, context: SpanCtx,
    run: impl Fn(Vec<MInsn>, SpanCtx) -> T, rate: impl Fn(&T) -> Option<(bool, Cost)>,
) -> T {
    let mut other = context.clone();
    other.profile.scan_before_rows ^= true;
    let first = run(insns.clone(), context);
    let rated = rate(&first);
    if rated == Some((true, Cost::default())) { return first }
    let second = run(insns, other);
    let better = match (rated, rate(&second)) {
        (Some((lands, cost)), Some((other_lands, other_cost))) => (!other_lands, other_cost) < (!lands, cost),
        (first, second) => first.is_none() && second.is_some(),
    };
    if better { second } else { first }
}

#[cfg(all(test, not(feature = "python")))]
mod tests {
    use super::*;

    #[test]
    fn the_better_order_wins() {
        let chosen = |rows: Option<(bool, Cost)>, scan: Option<(bool, Cost)>| {
            choose(Vec::new(), SpanCtx::default(), |_, context| context.profile.scan_before_rows,
                |&scanned| if scanned { scan } else { rows })
        };
        let cost = |cost| Some((true, cost));
        assert!(!chosen(cost([0, 1, 0, 9]), cost([0, 1, 0, 9])));
        assert!(chosen(cost([0, 1, 0, 9]), cost([0, 0, 2, 12])));
        assert!(!chosen(cost([0, 1, 0, 9]), cost([1, 0, 0, 0])));
        assert!(!chosen(cost([0, 1, 0, 9]), Some((false, [0; 4]))));
        assert!(chosen(None, cost([5, 0, 0, 0])));
        assert!(!chosen(None, None));
    }

    #[test]
    fn casts_do_not_count() {
        let mut cost = Cost::default();
        add_line(&mut cost, "  if Word(A) > MyWord(Bytes0010.A[I]) then goto L1;");
        assert_eq!(cost, [0, 1, 1, 4]);
        add_line(&mut cost, "  if Done then Exit;");
        assert_eq!(cost, [0, 1, 1, 5]);
    }
}
