import sys
import os
from datetime import datetime, timezone

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from core.graph_entities import NodeType
from core.attack_surface_graph import AttackSurfaceGraph

def test_node_instantiation():
    print("[TEST] Starting Graph Node Instantiation Test...")
    graph = AttackSurfaceGraph()
    graph.set_phase("RT0")
    
    try:
        print("[1/7] Registering Host...")
        host = graph.register_host(hostname="test.local", ip="127.0.0.1")
        assert host.node_type == NodeType.HOST
        print(f"  OK: {host.node_id}")
        
        print("[2/7] Registering Port...")
        port = graph.register_port(host=host, port_number=80)
        assert port.node_type == NodeType.PORT
        print(f"  OK: {port.node_id}")
        
        print("[3/7] Registering Service...")
        svc = graph.register_service(port=port, service_name="http")
        assert svc.node_type == NodeType.SERVICE
        print(f"  OK: {svc.node_id}")
        
        print("[4/7] Registering Endpoint...")
        ep = graph.register_endpoint(service=svc, path="/")
        assert ep.node_type == NodeType.ENDPOINT
        print(f"  OK: {ep.node_id}")
        
        print("[5/7] Registering Parameter...")
        param = graph.register_parameter(endpoint=ep, param_name="id")
        assert param.node_type == NodeType.PARAMETER
        print(f"  OK: {param.node_id}")
        
        print("[6/7] Registering Technology...")
        tech = graph.register_technology(parent=svc, tech_name="Nginx")
        assert tech.node_type == NodeType.TECHNOLOGY
        print(f"  OK: {tech.node_id}")
        
        print("[7/7] Registering Vulnerability...")
        vuln = graph.register_vulnerability(parent=ep, title="XSS")
        assert vuln.node_type == NodeType.VULNERABILITY
        print(f"  OK: {vuln.node_id}")
        
        print("\n[SUCCESS] All graph nodes instantiated correctly via call sites.")
        
    except TypeError as e:
        print(f"\n[FAILURE] Constructor mismatch detected: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"\n[ERROR] Unexpected error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    test_node_instantiation()
