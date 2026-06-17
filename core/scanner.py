"""
CyberAudit Pro - Scanner de Amenazas
Detecta spyware, procesos maliciosos, archivos sospechosos y conexiones anómalas.
"""

import os
import re
import json
import socket
import hashlib
import platform
import subprocess
from datetime import datetime
from pathlib import Path
import psutil


# ─────────────────────────────────────────────
#  FIRMAS DE PROCESOS MALICIOSOS CONOCIDOS
# ─────────────────────────────────────────────
MALICIOUS_PROCESSES = {
    "keyloggers": ["keylog", "logkeys", "revealer", "refog", "actual_spy", "spyrix", "kgb_spy"],
    "remote_access": ["njrat", "darkcomet", "nanocore", "asyncrat", "quasar", "remcos", "netbus",
                      "poison_ivy", "gh0st", "bifrost", "blackshades"],
    "spyware": ["spybot", "flexispy", "mspy", "hoverwatch", "spyera", "spousespy"],
    "miners": ["xmrig", "minerd", "cpuminer", "ethminer", "nicehash", "claymore"],
    "ransomware_indicators": ["cryptor", "locker", "ransom", "cipher_lock"],
}

SUSPICIOUS_PORTS = {
    1337: "Posible backdoor/RAT",
    4444: "Metasploit default",
    5555: "Android Debug Bridge / RAT",
    6667: "IRC (C2 botnet)",
    6666: "Backdoor común",
    31337: "Back Orifice RAT",
    12345: "NetBus RAT",
    1080: "Proxy SOCKS sospechoso",
    8080: "Proxy/Túnel sospechoso",
    9001: "Tor relay",
    9050: "Tor proxy",
}

SUSPICIOUS_EXTENSIONS = [
    ".exe", ".bat", ".vbs", ".ps1", ".cmd", ".scr", ".pif",
    ".jar", ".hta", ".lnk", ".msi", ".dll", ".sys"
]

PHISHING_DOWNLOAD_DIRS = [
    Path.home() / "Downloads",
    Path.home() / "Desktop",
    Path("/tmp") if platform.system() != "Windows" else Path(os.environ.get("TEMP", "C:/Temp")),
]

AUTOSTART_LOCATIONS = []
if platform.system() == "Windows":
    AUTOSTART_LOCATIONS = [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    ]
elif platform.system() == "Linux":
    AUTOSTART_LOCATIONS = [
        "/etc/init.d/",
        "/etc/cron.d/",
        str(Path.home() / ".config/autostart/"),
        "/etc/rc.local",
    ]
elif platform.system() == "Darwin":
    AUTOSTART_LOCATIONS = [
        str(Path.home() / "Library/LaunchAgents/"),
        "/Library/LaunchAgents/",
        "/Library/LaunchDaemons/",
    ]


def get_file_hash(filepath: str) -> str:
    """Calcula SHA256 de un archivo."""
    try:
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return "N/A"


def scan_processes() -> dict:
    """Escanea procesos activos buscando indicadores de compromiso."""
    results = {"suspicious": [], "total": 0, "risk_score": 0}
    
    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline", "username", "cpu_percent", "memory_percent"]):
        try:
            results["total"] += 1
            info = proc.info
            name_lower = (info.get("name") or "").lower()
            cmd = " ".join(info.get("cmdline") or []).lower()
            
            suspicion_reasons = []
            severity = "low"
            
            # Verificar contra firmas conocidas
            for category, signatures in MALICIOUS_PROCESSES.items():
                for sig in signatures:
                    if sig in name_lower or sig in cmd:
                        suspicion_reasons.append(f"Firma detectada: {sig} ({category})")
                        severity = "critical"
            
            # Proceso sin nombre o ruta
            if not info.get("name") or not info.get("exe"):
                suspicion_reasons.append("Proceso sin nombre/ruta ejecutable")
                severity = "medium"
            
            # Alto uso de CPU sin proceso conocido
            if (info.get("cpu_percent") or 0) > 80:
                suspicion_reasons.append(f"Uso inusual de CPU: {info['cpu_percent']}%")
                if severity == "low":
                    severity = "medium"
            
            # Proceso ejecutado desde directorio temporal
            exe = info.get("exe") or ""
            if any(tmp in exe.lower() for tmp in ["/tmp/", "\\temp\\", "\\appdata\\local\\temp\\"]):
                suspicion_reasons.append("Ejecutado desde directorio temporal")
                severity = "high"
            
            if suspicion_reasons:
                results["suspicious"].append({
                    "pid": info.get("pid"),
                    "name": info.get("name", "Desconocido"),
                    "exe": exe,
                    "user": info.get("username", "N/A"),
                    "cpu": info.get("cpu_percent", 0),
                    "memory": round(info.get("memory_percent") or 0, 2),
                    "reasons": suspicion_reasons,
                    "severity": severity,
                    "hash": get_file_hash(exe) if exe else "N/A",
                })
                results["risk_score"] += {"low": 1, "medium": 5, "high": 15, "critical": 30}.get(severity, 0)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    
    return results


def scan_network_connections() -> dict:
    """Analiza conexiones de red activas buscando actividad anómala."""
    results = {"suspicious": [], "total": 0, "foreign_ips": set()}
    
    try:
        connections = psutil.net_connections(kind="inet")
        results["total"] = len(connections)
        
        for conn in connections:
            suspicion_reasons = []
            severity = "low"
            
            laddr = conn.laddr
            raddr = conn.raddr
            
            if not raddr:
                continue
            
            remote_ip = raddr.ip
            remote_port = raddr.port
            local_port = laddr.port if laddr else 0
            
            results["foreign_ips"].add(remote_ip)
            
            # Puerto remoto sospechoso
            if remote_port in SUSPICIOUS_PORTS:
                suspicion_reasons.append(f"Puerto sospechoso {remote_port}: {SUSPICIOUS_PORTS[remote_port]}")
                severity = "high"
            
            # Puerto local sospechoso
            if local_port in SUSPICIOUS_PORTS:
                suspicion_reasons.append(f"Escuchando en puerto sospechoso {local_port}")
                severity = "high"
            
            # Conexiones a IPs privadas no estándar (posible lateral movement)
            if remote_ip.startswith("10.") or remote_ip.startswith("192.168."):
                if remote_port in [4444, 1337, 31337, 5555]:
                    suspicion_reasons.append("Conexión lateral a IP privada en puerto de RAT")
                    severity = "critical"
            
            # Intentar resolver hostname
            try:
                hostname = socket.gethostbyaddr(remote_ip)[0]
            except Exception:
                hostname = remote_ip
            
            if suspicion_reasons:
                # Obtener proceso asociado
                proc_name = "Desconocido"
                try:
                    if conn.pid:
                        proc = psutil.Process(conn.pid)
                        proc_name = proc.name()
                except Exception:
                    pass
                
                results["suspicious"].append({
                    "pid": conn.pid,
                    "process": proc_name,
                    "local_port": local_port,
                    "remote_ip": remote_ip,
                    "remote_port": remote_port,
                    "hostname": hostname,
                    "status": conn.status,
                    "reasons": suspicion_reasons,
                    "severity": severity,
                })
        
        results["foreign_ips"] = list(results["foreign_ips"])
    
    except Exception as e:
        results["error"] = str(e)
    
    return results


def scan_suspicious_files() -> dict:
    """Escanea directorios críticos buscando archivos sospechosos."""
    results = {"suspicious": [], "total_scanned": 0}
    
    for directory in PHISHING_DOWNLOAD_DIRS:
        if not directory.exists():
            continue
        
        try:
            for item in directory.iterdir():
                if not item.is_file():
                    continue
                
                results["total_scanned"] += 1
                suspicion_reasons = []
                severity = "low"
                
                name = item.name
                ext = item.suffix.lower()
                
                # Extensión peligrosa
                if ext in SUSPICIOUS_EXTENSIONS:
                    suspicion_reasons.append(f"Extensión ejecutable peligrosa: {ext}")
                    severity = "medium"
                
                # Doble extensión (truco común de phishing: documento.pdf.exe)
                parts = name.lower().split(".")
                if len(parts) > 2:
                    if parts[-1] in ["exe", "bat", "vbs", "scr", "cmd"]:
                        suspicion_reasons.append(f"Doble extensión detectada: {name} (técnica de engaño)")
                        severity = "high"
                
                # Nombres típicos de phishing
                phishing_names = ["invoice", "factura", "documento", "comprobante", "pago",
                                   "urgente", "contrato", "nomina", "recibo", "update", "patch"]
                name_lower = name.lower()
                for ph in phishing_names:
                    if ph in name_lower and ext in SUSPICIOUS_EXTENSIONS:
                        suspicion_reasons.append(f"Nombre típico de phishing con extensión ejecutable")
                        severity = "high"
                        break
                
                if suspicion_reasons:
                    stat = item.stat()
                    results["suspicious"].append({
                        "path": str(item),
                        "name": name,
                        "size_kb": round(stat.st_size / 1024, 2),
                        "modified": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M"),
                        "hash": get_file_hash(str(item)),
                        "reasons": suspicion_reasons,
                        "severity": severity,
                    })
        except PermissionError:
            continue
    
    return results


def scan_autostart() -> dict:
    """Revisa entradas de inicio automático del sistema."""
    results = {"entries": [], "suspicious": []}
    
    if platform.system() in ["Linux", "Darwin"]:
        for location in AUTOSTART_LOCATIONS:
            path = Path(location)
            if path.is_dir():
                for entry in path.iterdir():
                    entry_info = {"path": str(entry), "name": entry.name, "suspicious": False, "reason": ""}
                    
                    # Scripts en autostart con extensiones inusuales
                    if entry.suffix in [".sh", ".py", ".pl", ".rb"] and path == Path("/etc/cron.d/"):
                        entry_info["suspicious"] = True
                        entry_info["reason"] = "Script en cron con extensión interpretada"
                    
                    results["entries"].append(entry_info)
                    if entry_info["suspicious"]:
                        results["suspicious"].append(entry_info)
            
            elif path.is_file():
                results["entries"].append({"path": str(path), "name": path.name, "suspicious": False})
    
    elif platform.system() == "Windows":
        try:
            output = subprocess.check_output(
                ["reg", "query", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"],
                text=True, stderr=subprocess.DEVNULL
            )
            for line in output.strip().splitlines():
                if "REG_SZ" in line or "REG_EXPAND_SZ" in line:
                    results["entries"].append({"path": line.strip(), "name": line.split()[0], "suspicious": False})
        except Exception:
            pass
    
    return results


def calculate_risk_level(score: int) -> str:
    if score == 0:
        return "Limpio"
    elif score < 10:
        return "Bajo"
    elif score < 30:
        return "Medio"
    elif score < 60:
        return "Alto"
    else:
        return "Crítico"


def run_full_scan() -> dict:
    """Ejecuta el escaneo completo del sistema."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    print("[*] Escaneando procesos...")
    processes = scan_processes()
    
    print("[*] Analizando conexiones de red...")
    network = scan_network_connections()
    
    print("[*] Buscando archivos sospechosos...")
    files = scan_suspicious_files()
    
    print("[*] Revisando entradas de autostart...")
    autostart = scan_autostart()
    
    total_score = processes.get("risk_score", 0)
    total_score += len(network.get("suspicious", [])) * 10
    total_score += len(files.get("suspicious", [])) * 8
    total_score += len(autostart.get("suspicious", [])) * 5
    
    return {
        "timestamp": timestamp,
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "risk_score": total_score,
        "risk_level": calculate_risk_level(total_score),
        "processes": processes,
        "network": network,
        "files": files,
        "autostart": autostart,
        "summary": {
            "suspicious_processes": len(processes.get("suspicious", [])),
            "suspicious_connections": len(network.get("suspicious", [])),
            "suspicious_files": len(files.get("suspicious", [])),
            "suspicious_autostart": len(autostart.get("suspicious", [])),
        }
    }
