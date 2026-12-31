"""Exact test for exponential ambiguity inside one unbounded repeat.

A backtracking engine blows up exponentially when a loop can consume the same
text along two different paths that start and end at the same place. This
builds the position (Glushkov) automaton of the repeat, keeps count of
transitions that two different quantifiers both create (``(a+)+``), and
searches the pair graph for two paths ``p -> p`` that spell the same string.

A part that can match nothing in two ways (``(a?)?``) does the same inside a
loop, although it adds no second path through any character.

Bounded repeats are expanded as ``xx(x(x)?)?``, so ``a{0,2}`` is not treated
as ambiguous with itself.
"""

from __future__ import annotations

from typing import Optional

from .regex_ast import (
    Alt,
    AnchorEnd,
    AnchorStart,
    Class,
    Dot,
    DOT_RANGES,
    EmptyStr,
    Literal,
    Repeat,
    Seq,
    ranges_overlap,
)

MAX_POSITIONS = 300
MAX_VISITS = 5000  # bounds expansion of repeats that add no positions
MAX_PAIR_STEPS = 500_000  # bounds the pair graph, quadratic in the positions


class _TooLarge(Exception):
    pass


class _Positions:
    def __init__(self):
        self.ranges: list = []
        self.follow: list = []  # position -> {next position: ways to get there}
        self.empty_twice = False
        self.visits = 0

    def ways(self, count):
        """Number of ways to match nothing, capped at 2."""
        if count > 1:
            self.empty_twice = True
            return 2
        return count

    def leaf(self, ranges):
        if len(self.ranges) >= MAX_POSITIONS:
            raise _TooLarge
        self.ranges.append(ranges)
        self.follow.append({})
        p = len(self.ranges) - 1
        return 0, {p}, {p}

    def link(self, lasts, firsts):
        for p in lasts:
            for q in firsts:
                self.follow[p][q] = self.follow[p].get(q, 0) + 1

    # each method returns (ways to match nothing, first, last)

    def concat(self, a, b):
        self.link(a[2], b[1])
        return (
            self.ways(a[0] * b[0]),
            a[1] | b[1] if a[0] else a[1],
            a[2] | b[2] if b[0] else b[2],
        )

    def build(self, node):
        self.visits += 1
        if self.visits > MAX_VISITS:
            raise _TooLarge
        if isinstance(node, (EmptyStr, AnchorStart, AnchorEnd)):
            return 1, set(), set()
        if isinstance(node, Literal):
            c = ord(node.char)
            return self.leaf(((c, c),))
        if isinstance(node, Dot):
            return self.leaf(DOT_RANGES)
        if isinstance(node, Class):
            return self.leaf(node.resolved())
        if isinstance(node, Seq):
            out = (1, set(), set())
            for part in node.parts:
                out = self.concat(out, self.build(part))
            return out
        if isinstance(node, Alt):
            built = [self.build(b) for b in node.branches]
            return (
                self.ways(sum(b[0] for b in built)),
                set().union(*(b[1] for b in built)),
                set().union(*(b[2] for b in built)),
            )
        if isinstance(node, Repeat):
            return self.repeat(node)
        raise TypeError(f"unknown AST node {node!r}")

    def repeat(self, node):
        out = (1, set(), set())
        if max(node.min_count, node.max_count or 0) > MAX_POSITIONS:
            raise _TooLarge
        for _ in range(node.min_count):
            out = self.concat(out, self.build(node.node))
        if node.max_count is None:
            empty, first, last = self.build(node.node)
            self.link(last, first)
            # zero iterations, or one that matches nothing
            return self.concat(out, (self.ways(1 + empty), first, last))
        tail = (1, set(), set())
        for _ in range(node.max_count - node.min_count):
            inner = self.build(node.node)
            nested = self.concat(inner, tail)
            tail = (self.ways(1 + nested[0]), nested[1], nested[2])
        return self.concat(out, tail)


def _components(graph):
    """Strongly connected components (iterative Tarjan)."""
    index: dict = {}
    low: dict = {}
    stack: list = []
    on_stack: set = set()
    for root in graph:
        if root in index:
            continue
        work = [(root, iter(graph[root]))]
        index[root] = low[root] = len(index)
        stack.append(root)
        on_stack.add(root)
        while work:
            node, edges = work[-1]
            for nxt in edges:
                if nxt not in index:
                    index[nxt] = low[nxt] = len(index)
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, iter(graph[nxt])))
                    break
                if nxt in on_stack:
                    low[node] = min(low[node], index[nxt])
            else:
                work.pop()
                if work:
                    parent = work[-1][0]
                    low[parent] = min(low[parent], low[node])
                if low[node] == index[node]:
                    component = set()
                    while True:
                        item = stack.pop()
                        on_stack.discard(item)
                        component.add(item)
                        if item == node:
                            break
                    yield component


def exponentially_ambiguous(node) -> Optional[bool]:
    """True or False for *node*, or None when it is too large to decide."""
    positions = _Positions()
    try:
        positions.build(node)
    except _TooLarge:
        return None
    if positions.empty_twice:
        return True
    ranges, follow = positions.ranges, positions.follow
    live = [bool(r) for r in ranges]
    steps = {p: [q for q in follow[p] if live[q]] for p in range(len(ranges))}

    # Two ways to take one transition that lies on a cycle.
    for component in _components(steps):
        for p in component:
            if any(q in component and follow[p][q] > 1 for q in steps[p]):
                return True

    # Two different paths p -> p over the same string.
    overlap: dict = {}
    pairs: dict = {}
    todo = [(p, p) for p in range(len(ranges)) if live[p]]
    spent = 0
    while todo:
        pair = todo.pop()
        if pair in pairs:
            continue
        spent += len(steps[pair[0]]) * len(steps[pair[1]])
        if spent > MAX_PAIR_STEPS:
            return None
        nexts = []
        for a in steps[pair[0]]:
            for b in steps[pair[1]]:
                key = (a, b)
                if key not in overlap:
                    overlap[key] = a == b or ranges_overlap(ranges[a], ranges[b])
                if overlap[key]:
                    nexts.append(key)
        pairs[pair] = nexts
        todo.extend(nexts)
    for component in _components(pairs):
        if any(a == b for a, b in component) and any(a != b for a, b in component):
            return True
    return False
