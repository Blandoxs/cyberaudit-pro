"""
CyberAudit Pro - Servidor Principal
Dashboard web para auditoría de seguridad empresarial.
"""

import os
import json
import threading
from pathlib import Path
from flask import Flask, render_template, jsonify, request, send_file
from core.scanner import run_full_scan
from core.email_analyzer import connect_and_scan_emails
from core.cleaner import (
    kill_process, quarantine_file, restore_from_quarantine,
    list_quarantine, generate_report, read_audit_log
)

app = Flask(__name__)
app.secret_key = os.urandom(24)

# Estado global del escaneo
scan_state = {
    "running": False,
    "results": None,
    "email_results": None,
    "progress": 0,
    "status_msg": "Listo para escanear",
}


# ─────────────────────────────────────────────
#  RUTAS PRINCIPALES
# ─────────────────────────────────────────────

@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/scan/start", methods=["POST"])
def start_scan():
    """Inicia el escaneo del sistema en un hilo separado."""
    if scan_state["running"]:
        return jsonify({"error": "Ya hay un escaneo en progreso"}), 409
    
    def run_scan():
        scan_state["running"] = True
        scan_state["progress"] = 10
        scan_state["status_msg"] = "Escaneando procesos activos..."
        
        try:
            results = run_full_scan()
            scan_state["results"] = results
            scan_state["progress"] = 100
            scan_state["status_msg"] = f"Escaneo completado — Nivel de riesgo: {results['risk_level']}"
        except Exception as e:
            scan_state["status_msg"] = f"Error durante escaneo: {str(e)}"
        finally:
            scan_state["running"] = False
    
    thread = threading.Thread(target=run_scan, daemon=True)
    thread.start()
    
    return jsonify({"message": "Escaneo iniciado"})


@app.route("/api/scan/status")
def scan_status():
    """Retorna el estado actual del escaneo."""
    return jsonify({
        "running": scan_state["running"],
        "progress": scan_state["progress"],
        "status_msg": scan_state["status_msg"],
        "has_results": scan_state["results"] is not None,
    })


@app.route("/api/scan/results")
def scan_results():
    """Retorna los resultados del último escaneo."""
    if not scan_state["results"]:
        return jsonify({"error": "No hay resultados disponibles. Ejecuta un escaneo primero."}), 404
    return jsonify(scan_state["results"])


@app.route("/api/email/scan", methods=["POST"])
def scan_emails():
    """Escanea emails del servidor IMAP configurado."""
    data = request.json
    
    required = ["host", "username", "password"]
    for field in required:
        if not data.get(field):
            return jsonify({"error": f"Campo requerido: {field}"}), 400
    
    if scan_state["running"]:
        return jsonify({"error": "Ya hay un escaneo en progreso"}), 409
    
    def run_email_scan():
        scan_state["running"] = True
        scan_state["status_msg"] = "Conectando al servidor de correo..."
        scan_state["progress"] = 20
        
        try:
            results = connect_and_scan_emails(
                host=data["host"],
                port=int(data.get("port", 993)),
                username=data["username"],
                password=data["password"],
                use_ssl=data.get("use_ssl", True),
                folder=data.get("folder", "INBOX"),
                max_emails=int(data.get("max_emails", 50)),
            )
            scan_state["email_results"] = results
            scan_state["progress"] = 100
            
            if results["status"] == "error":
                scan_state["status_msg"] = f"Error: {results['error']}"
            else:
                scan_state["status_msg"] = (
                    f"Análisis de email completado — "
                    f"{results['total_analyzed']} emails, "
                    f"{results['suspicious_count']} sospechosos"
                )
        except Exception as e:
            scan_state["status_msg"] = f"Error en análisis de email: {str(e)}"
        finally:
            scan_state["running"] = False
    
    thread = threading.Thread(target=run_email_scan, daemon=True)
    thread.start()
    
    return jsonify({"message": "Análisis de email iniciado"})


@app.route("/api/email/results")
def email_results():
    """Retorna los resultados del análisis de email."""
    if not scan_state["email_results"]:
        return jsonify({"error": "No hay resultados de email disponibles."}), 404
    return jsonify(scan_state["email_results"])


# ─────────────────────────────────────────────
#  ACCIONES DE REMEDIACIÓN
# ─────────────────────────────────────────────

@app.route("/api/action/kill_process", methods=["POST"])
def api_kill_process():
    data = request.json
    pid = data.get("pid")
    if not pid:
        return jsonify({"error": "PID requerido"}), 400
    result = kill_process(int(pid))
    return jsonify(result)


@app.route("/api/action/quarantine", methods=["POST"])
def api_quarantine_file():
    data = request.json
    filepath = data.get("filepath")
    if not filepath:
        return jsonify({"error": "Ruta de archivo requerida"}), 400
    result = quarantine_file(filepath)
    return jsonify(result)


@app.route("/api/action/restore", methods=["POST"])
def api_restore_file():
    data = request.json
    qpath = data.get("quarantine_path")
    if not qpath:
        return jsonify({"error": "Ruta de cuarentena requerida"}), 400
    result = restore_from_quarantine(qpath)
    return jsonify(result)


@app.route("/api/quarantine/list")
def api_list_quarantine():
    return jsonify(list_quarantine())


@app.route("/api/report/generate", methods=["POST"])
def api_generate_report():
    """Genera y descarga el reporte de auditoría completo."""
    if not scan_state["results"] and not scan_state["email_results"]:
        return jsonify({"error": "No hay datos para generar el reporte"}), 400
    
    path = generate_report(
        scan_state.get("results") or {},
        scan_state.get("email_results") or {}
    )
    return jsonify({"path": path, "message": "Reporte generado exitosamente"})


@app.route("/api/report/download/<path:filename>")
def download_report(filename):
    reports_dir = Path(__file__).parent / "reports"
    file_path = reports_dir / Path(filename).name
    if file_path.exists():
        return send_file(str(file_path), as_attachment=True)
    return jsonify({"error": "Reporte no encontrado"}), 404


@app.route("/api/log")
def api_get_log():
    return jsonify({"entries": read_audit_log(100)})


@app.route("/api/clear_results", methods=["POST"])
def clear_results():
    """Limpia todos los resultados en memoria."""
    scan_state["results"] = None
    scan_state["email_results"] = None
    scan_state["progress"] = 0
    scan_state["status_msg"] = "Resultados borrados. Listo para nuevo escaneo."
    return jsonify({"message": "Resultados eliminados"})


if __name__ == "__main__":
    print("=" * 60)
    print("  CyberAudit Pro — Sistema de Auditoría de Seguridad")
    print("  Accede en: http://localhost:5000")
    print("=" * 60)
    app.run(host="0.0.0.0", port=5000, debug=False)
