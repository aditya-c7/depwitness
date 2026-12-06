import networkx as nx

from depwitness.schemas import DependencyEdge, PackageNode


def build_graph(packages: list[PackageNode], edges: list[DependencyEdge]) -> nx.DiGraph:
    graph = nx.DiGraph()
    for package in packages:
        graph.add_node(package.purl)
    for edge in edges:
        graph.add_edge(edge.source, edge.target)
    return graph


def shortest_depths(graph: nx.DiGraph, root_purl: str) -> dict[str, int]:
    try:
        lengths = nx.single_source_shortest_path_length(graph, root_purl)
        return dict(lengths)
    except Exception:
        return {}


def witness_path(graph: nx.DiGraph, root_purl: str, target_purl: str) -> list[str]:
    if root_purl not in graph or target_purl not in graph:
        return []
    try:
        return nx.shortest_path(graph, source=root_purl, target=target_purl)
    except Exception:
        return []


def node_by_purl(packages: list[PackageNode]) -> dict[str, PackageNode]:
    result: dict[str, PackageNode] = {}
    for package in packages:
        if package.purl not in result:
            result[package.purl] = package
    return result
