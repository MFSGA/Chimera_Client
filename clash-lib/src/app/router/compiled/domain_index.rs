//! The sealed minimum-index trie from meow-rs 058db74f (meow-trie/src/trie.rs,
//! meow-tunnel/src/match_engine.rs), specialized for DOMAIN/DOMAIN-SUFFIX.
//! Keep Chimera's byte-exact keys, use std's build-time maps, and leave any
//! unindexable rule in the ordered evaluator. No lookup-time allocations.
//! The MIT notice also covers the compiled plan and adapted tests.
// Copyright (c) 2026 Max Lv
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the “Software”), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

use std::{
    cmp::Ordering,
    collections::{HashMap, hash_map::Entry},
};

const MASK_EXACT: u8 = 1;
const MASK_DOT: u8 = 2;

struct BuildNode {
    label: u32,
    exact: Option<u32>,
    dot: Option<u32>,
}

pub(super) struct Builder {
    /// Index 0 is the root (created lazily on first insert).
    nodes: Vec<BuildNode>,
    key_bytes: usize,
    /// `(parent node, label id) → child node`.
    edges: HashMap<(u32, u32), u32>,
    /// Interned labels; id 0 is the empty root label.
    labels: HashMap<Box<str>, u32>,
}

impl Builder {
    pub(super) fn new() -> Self {
        Self {
            nodes: Vec::new(),
            key_bytes: 1,
            edges: HashMap::default(),
            labels: HashMap::default(),
        }
    }

    fn ensure_root(&mut self) {
        if self.nodes.is_empty() {
            self.labels.insert(Box::from(""), 0);
            self.nodes.push(BuildNode {
                label: 0,
                exact: None,
                dot: None,
            });
        }
    }

    fn child_or_insert(&mut self, parent: u32, label: &str) -> u32 {
        let id = match self.labels.get(label) {
            Some(&id) => id,
            None => {
                let id = self.labels.len() as u32;
                self.labels.insert(Box::from(label), id);
                id
            }
        };
        match self.edges.entry((parent, id)) {
            Entry::Occupied(e) => *e.get(),
            Entry::Vacant(e) => {
                let next = self.nodes.len() as u32;
                e.insert(next);
                self.nodes.push(BuildNode {
                    label: id,
                    exact: None,
                    dot: None,
                });
                next
            }
        }
    }

    pub(super) fn insert_rule(
        &mut self,
        index: usize,
        pattern: &str,
        suffix: bool,
    ) -> bool {
        let Ok(index) = u32::try_from(index) else {
            return false;
        };
        if !indexable_pattern(pattern) {
            return false;
        }
        // One byte per label delimiter bounds both the label arena and
        // number of nodes, including the root. On overflow stay on the
        // matcher path. Two values per node also fit the sampled u32 rank.
        let next = self
            .key_bytes
            .saturating_add(pattern.len())
            .saturating_add(1);
        if next > CHILD_MASK as usize {
            return false;
        }
        self.key_bytes = next;
        self.ensure_root();
        let mut node = 0;
        for label in pattern.rsplit('.') {
            node = self.child_or_insert(node, label);
        }
        let slot = &mut self.nodes[node as usize];
        // Both kinds own the apex. Only a suffix owns its subdomains.
        slot.exact.get_or_insert(index);
        if suffix {
            slot.dot.get_or_insert(index);
        }
        true
    }

    pub(super) fn into_sealed(mut self) -> Option<DomainIndex> {
        let n = self.nodes.len();
        if n == 0 {
            return None;
        }
        debug_assert!(n < (1 << MASK_SHIFT));

        // CSR grouping of children by parent (edges are unordered). The
        // fill pass advances each parent's cursor in place, so afterwards
        // `bounds[p]` is the *end* of parent p's run and `bounds[p - 1]`
        // (or 0) its start — one array instead of start + cursor copies,
        // which matters because the edge map is still alive here.
        let mut bounds = vec![0u32; n + 1];
        for &(parent, _) in self.edges.keys() {
            bounds[parent as usize + 1] += 1;
        }
        for i in 0..n {
            bounds[i + 1] += bounds[i];
        }
        let mut children_old = vec![0u32; n.saturating_sub(1)];
        for (&(parent, _), &child) in &self.edges {
            let slot = &mut bounds[parent as usize];
            children_old[*slot as usize] = child;
            *slot += 1;
        }
        self.edges = HashMap::default();
        let run = |p: usize| -> std::ops::Range<usize> {
            let start = if p == 0 { 0 } else { bounds[p - 1] as usize };
            start..bounds[p] as usize
        };

        // Label id → bytes, for sorting children and building the arena.
        let mut label_by_id: Vec<&str> = vec![""; self.labels.len()];
        for (label, &id) in &self.labels {
            label_by_id[id as usize] = label;
        }
        let nodes = &self.nodes;
        for p in 0..n {
            let group = &mut children_old[run(p)];
            group.sort_unstable_by(|&a, &b| {
                let la = label_by_id[nodes[a as usize].label as usize].as_bytes();
                let lb = label_by_id[nodes[b as usize].label as usize].as_bytes();
                la.cmp(lb)
            });
        }

        // Breadth-first renumbering: every node's children become one
        // contiguous run, and runs appear in node order, so `first_child`
        // of node i+1 doubles as the end of node i's run.
        let mut order: Vec<u32> = Vec::with_capacity(n);
        let mut first_child: Vec<u32> = Vec::with_capacity(n + 1);
        order.push(0);
        let mut i = 0;
        while i < order.len() {
            let old = order[i] as usize;
            first_child.push(order.len() as u32);
            order.extend_from_slice(&children_old[run(old)]);
            i += 1;
        }
        debug_assert_eq!(order.len(), n);
        drop(children_old);
        drop(bounds);

        // Arena: every label followed by a `.` terminator (labels come from
        // splitting on `.`, so the byte never occurs inside one). Nodes then
        // need only an offset, and comparisons read straight from the arena.
        let total_label_bytes: usize = label_by_id.iter().map(|l| l.len() + 1).sum();
        debug_assert!(total_label_bytes <= self.key_bytes);
        let mut label_offset: Vec<u32> = Vec::with_capacity(label_by_id.len());
        let mut labels: Vec<u8> = Vec::with_capacity(total_label_bytes);
        for label in &label_by_id {
            label_offset.push(labels.len() as u32);
            labels.extend_from_slice(label.as_bytes());
            labels.push(b'.');
        }
        drop(label_by_id);

        let mut sealed_nodes: Vec<Node> = Vec::with_capacity(n + 1);
        let mut values = Vec::new();
        let mut value_base = Vec::with_capacity(n / VALUE_BLOCK + 1);
        for (new_idx, &old) in order.iter().enumerate() {
            if new_idx % VALUE_BLOCK == 0 {
                value_base.push(values.len() as u32);
            }
            let node = &mut self.nodes[old as usize];
            let mut mask = 0u8;
            if let Some(v) = node.exact.take() {
                values.push(v);
                mask |= MASK_EXACT;
            }
            if let Some(v) = node.dot.take() {
                values.push(v);
                mask |= MASK_DOT;
            }
            sealed_nodes.push(Node {
                label: label_offset[node.label as usize],
                child_mask: first_child[new_idx] | (u32::from(mask) << MASK_SHIFT),
            });
        }
        // Sentinel: end of the last node's child run.
        sealed_nodes.push(Node {
            label: 0,
            child_mask: n as u32,
        });

        Some(DomainIndex {
            nodes: sealed_nodes.into_boxed_slice(),
            values: values.into_boxed_slice(),
            value_base: value_base.into_boxed_slice(),
            labels: labels.into_boxed_slice(),
        })
    }
}

// ---------------------------------------------------------------------------
// Sealed phase
// ---------------------------------------------------------------------------

const MASK_SHIFT: u32 = 29;
const CHILD_MASK: u32 = (1 << MASK_SHIFT) - 1;
/// Nodes per `value_base` sample. Value lookups (only on the hit path) popcount at most this many masks.
const VALUE_BLOCK: usize = 32;

/// One sealed node. `label` is the byte offset of this node's label in the
/// arena; `child_mask` packs the index of the first child (low 29 bits) with
/// the value-presence mask (high 3 bits).
#[derive(Clone, Copy)]
struct Node {
    label: u32,
    child_mask: u32,
}

impl Node {
    #[inline]
    fn first_child(self) -> usize {
        (self.child_mask & CHILD_MASK) as usize
    }

    #[inline]
    fn mask(self) -> u8 {
        (self.child_mask >> MASK_SHIFT) as u8
    }
}

pub(super) struct DomainIndex {
    /// `n + 1` entries; the trailing sentinel closes the last child run.
    nodes: Box<[Node]>,
    /// Present values in node order, exact/dot within a node.
    values: Box<[u32]>,
    /// `values` index of the first value in each `VALUE_BLOCK`-node block.
    value_base: Box<[u32]>,
    /// Deduplicated labels, each terminated by `.`.
    labels: Box<[u8]>,
}

impl DomainIndex {
    /// Byte-wise compare of the `.`-terminated label at `offset` against a
    /// query label (which never contains `.`). Orders exactly like
    /// `stored.cmp(query)` on the unterminated bytes, which is the order the
    /// child runs were sorted in.
    #[inline]
    fn cmp_label(&self, offset: u32, query: &[u8]) -> Ordering {
        let stored = &self.labels[offset as usize..];
        for (i, &q) in query.iter().enumerate() {
            let s = stored[i];
            if s == b'.' {
                return Ordering::Less;
            }
            match s.cmp(&q) {
                Ordering::Equal => {}
                non_eq => return non_eq,
            }
        }
        if stored[query.len()] == b'.' {
            Ordering::Equal
        } else {
            Ordering::Greater
        }
    }

    #[inline]
    fn children(&self, node: usize) -> (usize, &[Node]) {
        let start = self.nodes[node].first_child();
        let end = self.nodes[node + 1].first_child();
        (start, &self.nodes[start..end])
    }

    #[inline]
    fn find_child(&self, node: usize, label: &[u8]) -> Option<usize> {
        let (start, children) = self.children(node);
        children
            .binary_search_by(|c| self.cmp_label(c.label, label))
            .ok()
            .map(|i| start + i)
    }

    /// Index into `values` of this node's first value: sampled base plus
    /// the popcount of every earlier mask in the block.
    #[inline]
    fn value_index(&self, node: usize) -> usize {
        let block = node / VALUE_BLOCK;
        let mut idx = self.value_base[block] as usize;
        for n in &self.nodes[block * VALUE_BLOCK..node] {
            idx += (n.child_mask >> MASK_SHIFT).count_ones() as usize;
        }
        idx
    }

    #[inline]
    fn exact(&self, node: usize) -> Option<&u32> {
        let mask = self.nodes[node].mask();
        (mask & MASK_EXACT != 0).then(|| &self.values[self.value_index(node)])
    }

    #[inline]
    fn dot(&self, node: usize) -> Option<&u32> {
        let mask = self.nodes[node].mask();
        (mask & MASK_DOT != 0).then(|| {
            &self.values[self.value_index(node) + usize::from(mask & MASK_EXACT)]
        })
    }
}

impl DomainIndex {
    /// The earliest matching rule, even if a later pattern is more specific.
    pub(super) fn search(&self, query: &str) -> Option<usize> {
        let mut node = 0;
        let mut best = None;
        let mut labels = query.rsplit('.').peekable();
        while let Some(label) = labels.next() {
            let Some(child) = self.find_child(node, label.as_bytes()) else {
                break;
            };
            node = child;
            if labels.peek().is_none() {
                fold_min(&mut best, self.exact(node));
            } else {
                fold_min(&mut best, self.dot(node));
            }
        }
        best.map(|&index| index as usize)
    }
}

fn fold_min<'a, T: Ord>(best: &mut Option<&'a T>, candidate: Option<&'a T>) {
    if let Some(candidate) = candidate {
        match best {
            Some(current) if *current <= candidate => {}
            _ => *best = Some(candidate),
        }
    }
}

fn indexable_pattern(payload: &str) -> bool {
    !payload.is_empty()
        && payload.len() <= 255
        && payload.is_ascii()
        && !payload.starts_with(['.', '*', '+'])
        && !payload.ends_with('.')
        && !payload.contains("..")
}
