"""
eBPF-GNN: Web Security Operations Center (SOC) Server
Serves real-time interactive provenance graph visualization and simulation dashboard.
"""

import os
import json
import urllib.parse
from http.server import HTTPServer, BaseHTTPRequestHandler
from daemon.provenance_dag import ProvenanceDAG, EntityType
from daemon.telemetry_generator import TelemetryGenerator
from daemon.k8s_mitigation import K8sMitigationController
from gnn_engine.inference import BreakoutInferenceEngine


PORT = 8080
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HTML_FILE = os.path.join(BASE_DIR, "index.html")

# Initialize global ML & mitigation engines
ENGINE = BreakoutInferenceEngine(checkpoint_path="gnn_engine/weights/ebpf_gnn_best.pt", threshold=0.70)
MITIGATOR = K8sMitigationController(dry_run=True)
GENERATOR = TelemetryGenerator()


class DashboardHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/" or path == "/index.html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            with open(HTML_FILE, "rb") as f:
                self.wfile.write(f.read())

        elif path == "/api/simulate":
            scenario = query.get("scenario", ["nginx"])[0]
            dag = ProvenanceDAG()

            pod_name = "production-pod"
            if scenario == "dirty_pipe":
                events = GENERATOR.generate_dirty_pipe_exploit()
                pod_name = "vulnerable-web-pod"
            elif scenario == "runc_leak":
                events = GENERATOR.generate_runc_breakout_exploit()
                pod_name = "attacker-job-pod"
            elif scenario == "cgroup_esc":
                events = GENERATOR.generate_cap_sys_admin_release_agent_exploit()
                pod_name = "privileged-agent-pod"
            elif scenario == "docker_sock":
                events = GENERATOR.generate_docker_sock_exploit()
                pod_name = "monitoring-pod"
            elif scenario == "ptrace":
                events = GENERATOR.generate_ptrace_injection_exploit()
                pod_name = "debug-pod"
            else:  # nginx
                events = GENERATOR.generate_nginx_workload(num_requests=6)
                pod_name = "web-frontend-pod"

            for e in events:
                dag.add_event(e)

            root_pid = events[-1].pid
            subgraph = dag.extract_causal_subgraph(root_pid)
            inference_res = ENGINE.predict_subgraph(subgraph)
            mitre_info = MITIGATOR.classify_mitre_threat(subgraph)

            # Format graph for Vis.js
            nodes_data = []
            for n, d in subgraph.nodes(data=True):
                label = d.get("comm", "") or d.get("path", "") or str(n)
                etype = "PROCESS"
                if d.get("entity_type") == EntityType.FILE:
                    etype = "FILE"
                elif d.get("entity_type") == EntityType.NAMESPACE:
                    etype = "NAMESPACE"
                elif d.get("entity_type") == EntityType.SOCKET:
                    etype = "SOCKET"

                nodes_data.append({
                    "id": n,
                    "label": f"{etype[:4]}: {label}",
                    "type": etype,
                    "is_host_ns": d.get("is_host_ns", False),
                })

            edges_data = []
            for u, v, d in subgraph.edges(data=True):
                edges_data.append({
                    "from": u,
                    "to": v,
                    "label": d.get("action", "SYSCALL"),
                })

            response_payload = {
                "scenario": scenario,
                "pod_name": pod_name,
                "breakout_score": inference_res["breakout_score"],
                "is_anomalous": inference_res["is_anomalous"],
                "latency_ms": inference_res["latency_ms"],
                "mitre_id": mitre_info.technique_id,
                "mitre_name": mitre_info.technique_name,
                "high_risk_entities": inference_res["high_risk_entities"],
                "graph": {
                    "nodes": nodes_data,
                    "edges": edges_data,
                }
            }

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(response_payload).encode("utf-8"))

        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        # Silence default HTTP server console logging
        pass


def run_dashboard_server(port=PORT):
    server = HTTPServer(("0.0.0.0", port), DashboardHandler)
    print(f"[+] eBPF-GNN SOC Dashboard running at http://localhost:{port}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Stopping dashboard server...")
        server.server_close()


if __name__ == "__main__":
    run_dashboard_server()
