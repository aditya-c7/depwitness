from conftest import make_node

from depwitness.graph_engine import build_graph, node_by_purl, shortest_depths, witness_path
from depwitness.schemas import DependencyEdge


def _edge(source, target):
    return DependencyEdge(source=source, target=target, requirement="*")


def _cycle_parts():
    root = make_node("root", version="1.0.0", relation="SELF", depth=0)
    a = make_node("a", version="1.0.0", relation="direct", depth=1)
    b = make_node("b", version="1.0.0", relation="direct", depth=1)
    nodes = [root, a, b]
    edges = [
        _edge(root.purl, a.purl),
        _edge(a.purl, b.purl),
        _edge(b.purl, a.purl),
        _edge(root.purl, b.purl),
    ]
    return root, a, b, nodes, edges


def test_diamond_shortest_depths(synthetic_snapshot):
    graph = build_graph(synthetic_snapshot.packages, synthetic_snapshot.edges)
    root_purl = "pkg:npm/express@4.21.2"
    depths = shortest_depths(graph, root_purl)
    assert graph.number_of_nodes() == 5
    assert depths[root_purl] == 0
    assert depths["pkg:npm/a@1.0.0"] == 1
    assert depths["pkg:npm/b@1.0.0"] == 1
    assert depths["pkg:npm/c@1.0.0"] == 2
    assert depths["pkg:npm/d@1.0.0"] == 2


def test_cycle_depths_and_witness_path():
    root, a, b, nodes, edges = _cycle_parts()
    graph = build_graph(nodes, edges)
    depths = shortest_depths(graph, root.purl)
    assert depths[a.purl] == 1
    assert depths[b.purl] == 1
    assert all(value >= 0 for value in depths.values())
    assert witness_path(graph, root.purl, b.purl) == [root.purl, b.purl]


def test_witness_path_unreachable_is_empty():
    root, _a, _b, nodes, edges = _cycle_parts()
    isolated = make_node("z", version="1.0.0", relation="transitive", depth=2)
    graph = build_graph([*nodes, isolated], edges)
    assert witness_path(graph, root.purl, isolated.purl) == []


def test_node_by_purl_first_wins():
    first = make_node("dup", version="1.0.0", depth=1)
    second = make_node("dup", version="1.0.0", depth=7)
    result = node_by_purl([first, second])
    assert result[first.purl].depth == 1
