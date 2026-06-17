"""
CyberAudit Pro - Módulo de Limpieza y Cuarentena
Permite terminar procesos maliciosos, mover archivos a cuarentena y generar reportes.
"""

import os
import json
import shutil
import signal
import platform
import subprocess
from pathlib import Path
from datetime import datetime

QUARANTINE_DIR = Path(__file__).parent.parent / "quarantine"
REPORTS_DIR = Path(__file__).parent.parent / "reports"
LOG_FILE = Path(__file__).parent.parent / "audit.log"

QUARANTINE_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)


def log_action(action: str, details: str, result: str):
    """Registra acciones en el log de auditoría."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] [{result}] {action}: {details}\n"
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(entry)


def kill_process(pid: int) -> dict:
    """Termina un proceso por su PID."""
    result = {"success": False, "message": ""}
    
    try:
        if platform.system() == "Windows":
            subprocess.run(["taskkill", "/F", "/PID", str(pid)],
                           check=True, capture_output=True)
        else:
            os.kill(pid, signal.SIGKILL)
        
        result["success"] = True
        result["message"] = f"Proceso {pid} terminado exitosamente"
        log_action("KILL_PROCESS", f"PID={pid}", "SUCCESS")
    
    except ProcessLookupError:
        result["message"] = f"El proceso {pid} ya no existe"
        log_action("KILL_PROCESS", f"PID={pid}", "NOT_FOUND")
    except PermissionError:
        result["message"] = f"Sin permisos para terminar el proceso {pid}. Requiere privilegios de administrador."
        log_action("KILL_PROCESS", f"PID={pid}", "PERMISSION_DENIED")
    except Exception as e:
        result["message"] = str(e)
        log_action("KILL_PROCESS", f"PID={pid}", f"ERROR: {e}")
    
    return result


def quarantine_file(filepath: str) -> dict:
    """Mueve un archivo a cuarentena."""
    result = {"success": False, "message": "", "quarantine_path": ""}
    
    source = Path(filepath)
    if not source.exists():
        result["message"] = f"Archivo no encontrado: {filepath}"
        return result
    
    try:
        # Crear nombre único en cuarentena
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        dest_name = f"{timestamp}_{source.name}.quarantined"
        dest = QUARANTINE_DIR / dest_name
        
        shutil.move(str(source), str(dest))
        
        # Guardar metadata
        meta = {
            "original_path": str(source),
            "quarantine_path": str(dest),
            "timestamp": timestamp,
            "reason": "Movido a cuarentena por CyberAudit Pro",
        }
        with open(str(dest) + ".meta.json", "w") as f:
            json.dump(meta, f, indent=2)
        
        result["success"] = True
        result["message"] = f"Archivo movido a cuarentena: {dest_name}"
        result["quarantine_path"] = str(dest)
        log_action("QUARANTINE_FILE", filepath, "SUCCESS")
    
    except PermissionError:
        result["message"] = "Sin permisos para mover el archivo. Requiere privilegios de administrador."
        log_action("QUARANTINE_FILE", filepath, "PERMISSION_DENIED")
    except Exception as e:
        result["message"] = str(e)
        log_action("QUARANTINE_FILE", filepath, f"ERROR: {e}")
    
    return result


def restore_from_quarantine(quarantine_path: str) -> dict:
    """Restaura un archivo desde cuarentena a su ubicación original."""
    result = {"success": False, "message": ""}
    
    meta_path = quarantine_path + ".meta.json"
    
    try:
        with open(meta_path) as f:
            meta = json.load(f)
        
        original = meta["original_path"]
        shutil.move(quarantine_path, original)
        os.remove(meta_path)
        
        result["success"] = True
        result["message"] = f"Archivo restaurado a: {original}"
        log_action("RESTORE_FILE", original, "SUCCESS")
    
    except FileNotFoundError:
        result["message"] = "Archivo de cuarentena o metadatos no encontrado"
    except Exception as e:
        result["message"] = str(e)
    
    return result


def list_quarantine() -> list:
    """Lista todos los archivos en cuarentena."""
    quarantined = []
    
    for item in QUARANTINE_DIR.iterdir():
        if item.suffix == ".quarantined":
            meta_path = str(item) + ".meta.json"
            meta = {}
            
            if Path(meta_path).exists():
                try:
                    with open(meta_path) as f:
                        meta = json.load(f)
                except Exception:
                    pass
            
            quarantined.append({
                "quarantine_path": str(item),
                "filename": item.name,
                "size_kb": round(item.stat().st_size / 1024, 2),
                "original_path": meta.get("original_path", "Desconocido"),
                "timestamp": meta.get("timestamp", "Desconocido"),
            })
    
    return quarantined


def generate_report(scan_results: dict, email_results: dict = None) -> str:
    """Genera un reporte JSON de la auditoría completa."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_name = f"audit_report_{timestamp}.json"
    report_path = REPORTS_DIR / report_name
    
    report = {
        "report_metadata": {
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "CyberAudit Pro",
            "version": "1.0.0",
        },
        "system_scan": scan_results,
        "email_analysis": email_results or {},
    }
    
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False, default=str)
    
    log_action("GENERATE_REPORT", str(report_path), "SUCCESS")
    return str(report_path)


def read_audit_log(last_n: int = 100) -> list:
    """Lee las últimas N entradas del log de auditoría."""
    if not LOG_FILE.exists():
        return []
    
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()
    
    return [line.strip() for line in lines[-last_n:] if line.strip()]
