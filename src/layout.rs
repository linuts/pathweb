//! Longest-path ranks for the layered view.
//!
//! Ranking by the smallest TTL a router was ever seen at pulls that router
//! into an early column. A longer path to the same router then has to draw
//! right-to-left to reach it. The layered view does not do that.
//!
//! Ranks are the longest path from an origin, after feedback edges (the
//! lightest edge on each cycle) have been set aside. A target with nothing
//! downstream is then moved to the last rank, so a short path reaches it by
//! a long forward edge instead of by sitting in an early column. Every edge
//! that is not feedback satisfies `rank(dst) > rank(src)`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Debug)]
pub struct RankNode {
    pub id: i64,
    pub is_root: bool,
    pub is_target: bool,
}

#[derive(Clone, Debug)]
pub struct RankEdge {
    pub source: i64,
    pub target: i64,
    /// How many traces traversed the edge. A light edge is the one removed
    /// when a cycle has to be broken.
    pub weight: i64,
}

#[derive(Clone, Debug)]
pub struct Ranking {
    pub rank: BTreeMap<i64, u32>,
    /// Edges removed so the rest is a DAG. The original direction is kept so
    /// the UI can draw them as a distinct backward hint.
    pub feedback: BTreeSet<(i64, i64)>,
}

pub fn assign_ranks(nodes: &[RankNode], edges: &[RankEdge]) -> Ranking {
    let mut ids: BTreeSet<i64> = nodes.iter().map(|n| n.id).collect();
    for edge in edges {
        ids.insert(edge.source);
        ids.insert(edge.target);
    }

    let mut weight: BTreeMap<(i64, i64), i64> = BTreeMap::new();
    for edge in edges {
        if edge.source == edge.target {
            continue;
        }
        let slot = weight.entry((edge.source, edge.target)).or_insert(0);
        *slot += edge.weight.max(1);
    }

    let feedback = break_cycles(&weight);
    for edge in &feedback {
        weight.remove(edge);
    }

    let mut succ: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    let mut indeg: BTreeMap<i64, usize> = BTreeMap::new();
    for id in &ids {
        succ.entry(*id).or_default();
        indeg.entry(*id).or_insert(0);
    }
    for &(src, dst) in weight.keys() {
        succ.entry(src).or_default().push(dst);
        *indeg.entry(dst).or_insert(0) += 1;
    }

    let mut rank: BTreeMap<i64, u32> = ids.iter().map(|id| (*id, 0)).collect();
    let roots: BTreeSet<i64> = nodes.iter().filter(|n| n.is_root).map(|n| n.id).collect();
    let mut queue: VecDeque<i64> = indeg
        .iter()
        .filter(|(_, d)| **d == 0)
        .map(|(id, _)| *id)
        .collect();
    let mut queued: Vec<i64> = queue.drain(..).collect();
    queued.sort_by_key(|id| if roots.contains(id) { 0 } else { 1 });
    queue.extend(queued);
    let mut seen = 0usize;
    while let Some(id) = queue.pop_front() {
        seen += 1;
        let here = rank[&id];
        for &dst in succ.get(&id).into_iter().flatten() {
            let next = rank.get_mut(&dst).expect("dst is a known node");
            if *next < here.saturating_add(1) {
                *next = here.saturating_add(1);
            }
            let left = indeg.get_mut(&dst).expect("degree");
            *left = left.saturating_sub(1);
            if *left == 0 {
                queue.push_back(dst);
            }
        }
    }
    // A cycle that the breaker missed stays at 0 rather than spinning.
    let _ = seen;

    let targets: BTreeSet<i64> = nodes.iter().filter(|n| n.is_target).map(|n| n.id).collect();
    pin_sinks(&mut rank, &succ, &targets);
    // Pinning a sink to the far rank can never put it left of a predecessor,
    // but a later repair keeps the invariant obvious if a target also has
    // an outgoing edge and was not treated as a sink.
    repair_forward(&mut rank, &weight);

    Ranking { rank, feedback }
}

/// True when every kept edge moves to a strictly later rank.
pub fn edges_point_forward(ranking: &Ranking, edges: &[RankEdge]) -> bool {
    edges.iter().all(|edge| {
        if ranking.feedback.contains(&(edge.source, edge.target)) {
            return true;
        }
        match (
            ranking.rank.get(&edge.source),
            ranking.rank.get(&edge.target),
        ) {
            (Some(src), Some(dst)) => dst > src,
            _ => false,
        }
    })
}

fn pin_sinks(
    rank: &mut BTreeMap<i64, u32>,
    succ: &BTreeMap<i64, Vec<i64>>,
    targets: &BTreeSet<i64>,
) {
    let max_rank = rank.values().copied().max().unwrap_or(0);
    for id in targets {
        let outgoing = succ.get(id).map(|v| v.len()).unwrap_or(0);
        if outgoing == 0 {
            if let Some(slot) = rank.get_mut(id) {
                *slot = max_rank;
            }
        }
    }
}

fn repair_forward(rank: &mut BTreeMap<i64, u32>, edges: &BTreeMap<(i64, i64), i64>) {
    let n = rank.len().max(1);
    for _ in 0..n {
        let mut moved = false;
        for &(src, dst) in edges.keys() {
            let src_rank = rank.get(&src).copied().unwrap_or(0);
            let dst_rank = rank.get(&dst).copied().unwrap_or(0);
            if dst_rank <= src_rank {
                rank.insert(dst, src_rank.saturating_add(1));
                moved = true;
            }
        }
        if !moved {
            break;
        }
    }
}

fn break_cycles(weight: &BTreeMap<(i64, i64), i64>) -> BTreeSet<(i64, i64)> {
    let mut active = weight.clone();
    let mut feedback = BTreeSet::new();
    while let Some(cycle) = find_cycle(&active) {
        let Some(&(src, dst)) = cycle
            .iter()
            .min_by_key(|edge| (active.get(edge).copied().unwrap_or(0), edge.0, edge.1))
        else {
            break;
        };
        feedback.insert((src, dst));
        active.remove(&(src, dst));
        if feedback.len() > weight.len() {
            break;
        }
    }
    feedback
}

fn find_cycle(edges: &BTreeMap<(i64, i64), i64>) -> Option<Vec<(i64, i64)>> {
    let mut adj: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    for &(src, dst) in edges.keys() {
        adj.entry(src).or_default().push(dst);
        adj.entry(dst).or_default();
    }
    let mut color: BTreeMap<i64, u8> = BTreeMap::new();
    let mut parent: BTreeMap<i64, i64> = BTreeMap::new();
    let nodes: Vec<i64> = adj.keys().copied().collect();
    for start in nodes {
        if color.get(&start).copied().unwrap_or(0) != 0 {
            continue;
        }
        if let Some(back) = dfs_cycle(start, &adj, &mut color, &mut parent) {
            return Some(cycle_from_back_edge(back, &parent));
        }
    }
    None
}

fn dfs_cycle(
    start: i64,
    adj: &BTreeMap<i64, Vec<i64>>,
    color: &mut BTreeMap<i64, u8>,
    parent: &mut BTreeMap<i64, i64>,
) -> Option<(i64, i64)> {
    let mut stack = vec![(start, 0usize)];
    color.insert(start, 1);
    while let Some((node, idx)) = stack.pop() {
        let nexts = adj.get(&node).map(|v| v.as_slice()).unwrap_or(&[]);
        if idx < nexts.len() {
            stack.push((node, idx + 1));
            let nxt = nexts[idx];
            match color.get(&nxt).copied().unwrap_or(0) {
                1 => return Some((node, nxt)),
                0 => {
                    parent.insert(nxt, node);
                    color.insert(nxt, 1);
                    stack.push((nxt, 0));
                }
                _ => {}
            }
        } else {
            color.insert(node, 2);
        }
    }
    None
}

fn cycle_from_back_edge(back: (i64, i64), parent: &BTreeMap<i64, i64>) -> Vec<(i64, i64)> {
    let (src, dst) = back;
    let mut cycle = vec![(src, dst)];
    let mut cursor = src;
    let mut guard = 0;
    while cursor != dst && guard < parent.len() + 1 {
        let Some(&prev) = parent.get(&cursor) else {
            break;
        };
        cycle.push((prev, cursor));
        cursor = prev;
        guard += 1;
    }
    cycle
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: i64, root: bool, target: bool) -> RankNode {
        RankNode {
            id,
            is_root: root,
            is_target: target,
        }
    }

    fn edge(source: i64, target: i64, weight: i64) -> RankEdge {
        RankEdge {
            source,
            target,
            weight,
        }
    }

    #[test]
    fn a_short_path_and_a_long_path_both_point_forward_at_one_target() {
        // Origin, one intermediate, target: two hops.
        // Origin plus eight intermediates, target: nine hops.
        let mut nodes = vec![node(0, true, false), node(100, false, true)];
        let mut edges = vec![edge(0, 1, 3), edge(1, 100, 3)];
        nodes.push(node(1, false, false));
        let mut prev = 0;
        for hop in 2..=9 {
            nodes.push(node(hop as i64, false, false));
            edges.push(edge(prev, hop as i64, 1));
            prev = hop as i64;
        }
        edges.push(edge(9, 100, 1));

        let ranking = assign_ranks(&nodes, &edges);
        assert!(
            edges_point_forward(&ranking, &edges),
            "ranks {:?} feedback {:?}",
            ranking.rank,
            ranking.feedback
        );
        assert!(ranking.rank[&100] > ranking.rank[&1]);
        assert!(
            ranking.rank[&100] >= 9,
            "target sits at the end of the long path"
        );
        assert!(ranking.rank[&100] > ranking.rank[&1]);
        // The short edge spans columns; it does not pull the target backward.
        assert!(ranking.rank[&100] - ranking.rank[&1] > 1);
    }

    #[test]
    fn the_lightest_edge_on_a_cycle_is_the_one_set_aside() {
        let nodes = vec![
            node(1, true, false),
            node(2, false, false),
            node(3, false, false),
        ];
        let edges = vec![edge(1, 2, 5), edge(2, 3, 1), edge(3, 1, 4)];
        let ranking = assign_ranks(&nodes, &edges);
        assert!(ranking.feedback.contains(&(2, 3)));
        assert!(edges_point_forward(&ranking, &edges));
    }
}
