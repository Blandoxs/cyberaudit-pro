"""
CyberAudit Pro - Analizador de Emails
Detecta phishing, spoofing, enlaces maliciosos y adjuntos peligrosos en correos.
"""

import re
import ssl
import imaplib
import email
import socket
import urllib.parse
from email.header import decode_header
from datetime import datetime
from typing import Optional


# ─────────────────────────────────────────────
#  INDICADORES DE PHISHING
# ─────────────────────────────────────────────
PHISHING_KEYWORDS = [
    # Urgencia y presión
    "urgente", "urgent", "inmediatamente", "immediately", "expire", "expira",
    "suspendida", "suspended", "blocked", "bloqueada", "verify now", "verifique ahora",
    "account suspended", "cuenta suspendida", "action required", "acción requerida",
    
    # Engaño financiero
    "transferencia bancaria", "wire transfer", "criptomonedas", "bitcoin",
    "ganaste", "you won", "premio", "prize", "lottery", "lotería",
    "reembolso", "refund", "factura pendiente", "invoice overdue",
    
    # Credenciales
    "click here to verify", "haga clic para verificar", "reset password",
    "restablecer contraseña", "confirm your identity", "confirme su identidad",
    "update your information", "actualice su información",
    
    # Amenazas
    "legal action", "acción legal", "lawsuit", "demanda", "arresto", "arrest",
    "irs", "sat", "hacienda", "servicio de impuestos",
]

SUSPICIOUS_DOMAINS = [
    # Dominios conocidos de phishing (patrones)
    r"paypa1\.com", r"g00gle\.com", r"amaz0n\.com", r"micros0ft\.com",
    r"[a-z]+-secure\.com", r"[a-z]+-login\.com", r"[a-z]+-verify\.",
    r"[a-z]+-update\.", r"account-[a-z]+\.com", r"[a-z]+\.tk$",
    r"[a-z]+\.ml$", r"[a-z]+\.ga$", r"[a-z]+\.cf$", r"[a-z]+\.gq$",
]

DANGEROUS_ATTACHMENTS = [
    ".exe", ".bat", ".vbs", ".ps1", ".cmd", ".scr", ".pif",
    ".jar", ".hta", ".lnk", ".msi", ".iso", ".img",
    ".doc", ".docm", ".xlsm", ".pptm",  # Office con macros
    ".zip", ".rar", ".7z",  # Archivos comprimidos (pueden ocultar malware)
]

LEGITIMATE_SENDERS = [
    "google.com", "microsoft.com", "apple.com", "amazon.com",
    "paypal.com", "banco", "bancomer", "banamex", "bbva", "hsbc",
]


def decode_mime_words(s: str) -> str:
    """Decodifica caracteres especiales en encabezados de email."""
    if not s:
        return ""
    decoded_fragments = decode_header(s)
    result = []
    for fragment, encoding in decoded_fragments:
        if isinstance(fragment, bytes):
            try:
                result.append(fragment.decode(encoding or "utf-8", errors="replace"))
            except Exception:
                result.append(fragment.decode("latin-1", errors="replace"))
        else:
            result.append(fragment)
    return "".join(result)


def extract_urls(text: str) -> list:
    """Extrae todas las URLs del texto."""
    url_pattern = re.compile(
        r'https?://[^\s<>"{}|\\^`\[\]]*', re.IGNORECASE
    )
    return url_pattern.findall(text)


def analyze_url(url: str) -> dict:
    """Analiza una URL buscando indicadores de phishing."""
    result = {"url": url, "suspicious": False, "reasons": [], "severity": "low"}
    
    try:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc.lower()
        
        # IP en lugar de dominio
        try:
            socket.inet_aton(domain.split(":")[0])
            result["suspicious"] = True
            result["reasons"].append("URL usa dirección IP en lugar de dominio")
            result["severity"] = "high"
        except socket.error:
            pass
        
        # Muchos subdominios (técnica de confusión)
        if domain.count(".") > 3:
            result["suspicious"] = True
            result["reasons"].append(f"Demasiados subdominios: {domain}")
            result["severity"] = "medium"
        
        # Dominio con números sustituyendo letras (typosquatting)
        typosquat_pattern = re.compile(r'[a-z]+[0-9][a-z]*\.(com|net|org)')
        if typosquat_pattern.search(domain):
            result["suspicious"] = True
            result["reasons"].append(f"Posible typosquatting: {domain}")
            result["severity"] = "high"
        
        # Dominios sospechosos conocidos
        for pattern in SUSPICIOUS_DOMAINS:
            if re.search(pattern, domain):
                result["suspicious"] = True
                result["reasons"].append(f"Dominio coincide con patrón de phishing: {pattern}")
                result["severity"] = "critical"
        
        # URL muy larga (ofuscación)
        if len(url) > 200:
            result["suspicious"] = True
            result["reasons"].append("URL sospechosamente larga (posible ofuscación)")
            if result["severity"] == "low":
                result["severity"] = "medium"
        
        # Caracteres de encoding en URL
        if "%40" in url or "%2F%2F" in url or url.count("%") > 5:
            result["suspicious"] = True
            result["reasons"].append("URL con encoding excesivo (posible ofuscación)")
        
        # TLDs gratuitos usados en phishing
        free_tlds = [".tk", ".ml", ".ga", ".cf", ".gq"]
        for tld in free_tlds:
            if domain.endswith(tld):
                result["suspicious"] = True
                result["reasons"].append(f"TLD gratuito asociado a phishing: {tld}")
                result["severity"] = "high"
    
    except Exception as e:
        result["error"] = str(e)
    
    return result


def analyze_email_headers(msg: email.message.Message) -> dict:
    """Analiza cabeceras del email buscando spoofing y anomalías."""
    header_analysis = {"issues": [], "severity": "low"}
    
    # Verificar SPF/DKIM/DMARC en cabeceras recibidas
    received_spf = msg.get("Received-SPF", "")
    authentication_results = msg.get("Authentication-Results", "")
    
    if received_spf and "fail" in received_spf.lower():
        header_analysis["issues"].append("SPF FAIL: El servidor no está autorizado para enviar desde este dominio")
        header_analysis["severity"] = "critical"
    elif not received_spf:
        header_analysis["issues"].append("Sin registro SPF (posible spoofing)")
        header_analysis["severity"] = "medium"
    
    if authentication_results:
        if "dkim=fail" in authentication_results.lower():
            header_analysis["issues"].append("DKIM FAIL: Firma digital inválida")
            header_analysis["severity"] = "critical"
        if "dmarc=fail" in authentication_results.lower():
            header_analysis["issues"].append("DMARC FAIL: Política de autenticación violada")
            header_analysis["severity"] = "critical"
    
    # Verificar discrepancia entre From y Reply-To
    from_header = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    
    if reply_to and from_header:
        from_domain = re.search(r"@([^\s>]+)", from_header)
        reply_domain = re.search(r"@([^\s>]+)", reply_to)
        
        if from_domain and reply_domain:
            if from_domain.group(1).lower() != reply_domain.group(1).lower():
                header_analysis["issues"].append(
                    f"Reply-To diferente al From: {reply_domain.group(1)} vs {from_domain.group(1)}"
                )
                if header_analysis["severity"] == "low":
                    header_analysis["severity"] = "high"
    
    # Revisar X-Mailer por herramientas de spam
    x_mailer = msg.get("X-Mailer", "")
    spam_mailers = ["mass mailer", "bulk", "sendblaster", "atomic email", "gammadyne"]
    if any(sm in x_mailer.lower() for sm in spam_mailers):
        header_analysis["issues"].append(f"Mailer asociado a spam: {x_mailer}")
    
    return header_analysis


def analyze_single_email(msg: email.message.Message, uid: str) -> dict:
    """Analiza un email completo buscando indicadores de phishing."""
    
    # Extraer metadatos
    subject = decode_mime_words(msg.get("Subject", "(Sin asunto)"))
    from_addr = decode_mime_words(msg.get("From", ""))
    to_addr = decode_mime_words(msg.get("To", ""))
    date_str = msg.get("Date", "")
    
    result = {
        "uid": uid,
        "subject": subject,
        "from": from_addr,
        "to": to_addr,
        "date": date_str,
        "risk_score": 0,
        "severity": "clean",
        "phishing_indicators": [],
        "suspicious_urls": [],
        "dangerous_attachments": [],
        "header_issues": [],
    }
    
    # ── Analizar cabeceras
    header_result = analyze_email_headers(msg)
    if header_result["issues"]:
        result["header_issues"] = header_result["issues"]
        score_map = {"low": 0, "medium": 10, "high": 20, "critical": 40}
        result["risk_score"] += score_map.get(header_result["severity"], 0)
    
    # ── Analizar asunto
    subject_lower = subject.lower()
    for keyword in PHISHING_KEYWORDS:
        if keyword in subject_lower:
            result["phishing_indicators"].append(f"Palabra clave de phishing en asunto: '{keyword}'")
            result["risk_score"] += 5
    
    # ── Extraer y analizar cuerpo
    body_text = ""
    body_html = ""
    
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            
            # Detectar adjuntos peligrosos
            filename = part.get_filename()
            if filename:
                filename_decoded = decode_mime_words(filename)
                ext = "." + filename_decoded.rsplit(".", 1)[-1].lower() if "." in filename_decoded else ""
                
                if ext in DANGEROUS_ATTACHMENTS:
                    result["dangerous_attachments"].append({
                        "filename": filename_decoded,
                        "extension": ext,
                        "severity": "critical" if ext in [".exe", ".bat", ".vbs", ".ps1"] else "high",
                    })
                    result["risk_score"] += 30 if ext in [".exe", ".bat"] else 15
            
            # Extraer texto
            if content_type == "text/plain":
                try:
                    body_text += part.get_payload(decode=True).decode("utf-8", errors="replace")
                except Exception:
                    pass
            elif content_type == "text/html":
                try:
                    body_html += part.get_payload(decode=True).decode("utf-8", errors="replace")
                except Exception:
                    pass
    else:
        try:
            payload = msg.get_payload(decode=True)
            if payload:
                body_text = payload.decode("utf-8", errors="replace")
        except Exception:
            pass
    
    full_body = body_text + body_html
    
    # Analizar palabras clave en cuerpo
    body_lower = full_body.lower()
    keyword_hits = []
    for keyword in PHISHING_KEYWORDS:
        if keyword in body_lower:
            keyword_hits.append(keyword)
    
    if len(keyword_hits) >= 3:
        result["phishing_indicators"].append(
            f"Múltiples palabras clave de phishing en cuerpo: {', '.join(keyword_hits[:5])}"
        )
        result["risk_score"] += len(keyword_hits) * 3
    
    # Analizar URLs
    urls = extract_urls(full_body)
    for url in urls[:20]:  # Limitar a 20 URLs por email
        url_analysis = analyze_url(url)
        if url_analysis["suspicious"]:
            result["suspicious_urls"].append(url_analysis)
            result["risk_score"] += {"low": 2, "medium": 10, "high": 20, "critical": 35}.get(
                url_analysis["severity"], 0
            )
    
    # Determinar severidad final
    score = result["risk_score"]
    if score == 0:
        result["severity"] = "clean"
    elif score < 15:
        result["severity"] = "low"
    elif score < 35:
        result["severity"] = "medium"
    elif score < 60:
        result["severity"] = "high"
    else:
        result["severity"] = "critical"
    
    return result


def connect_and_scan_emails(
    host: str,
    port: int,
    username: str,
    password: str,
    use_ssl: bool = True,
    folder: str = "INBOX",
    max_emails: int = 50,
) -> dict:
    """Conecta a servidor IMAP y escanea emails buscando phishing."""
    
    results = {
        "status": "ok",
        "host": host,
        "username": username,
        "folder": folder,
        "total_analyzed": 0,
        "suspicious_count": 0,
        "emails": [],
        "error": None,
    }
    
    try:
        # Conectar
        if use_ssl:
            context = ssl.create_default_context()
            mail = imaplib.IMAP4_SSL(host, port, ssl_context=context)
        else:
            mail = imaplib.IMAP4(host, port)
        
        mail.login(username, password)
        mail.select(folder)
        
        # Buscar emails recientes
        _, data = mail.search(None, "ALL")
        email_ids = data[0].split()
        
        # Tomar los más recientes
        recent_ids = email_ids[-max_emails:] if len(email_ids) > max_emails else email_ids
        recent_ids = list(reversed(recent_ids))  # Más recientes primero
        
        results["total_in_folder"] = len(email_ids)
        
        for uid in recent_ids:
            try:
                _, msg_data = mail.fetch(uid, "(RFC822)")
                if not msg_data or not msg_data[0]:
                    continue
                
                raw_email = msg_data[0][1]
                msg = email.message_from_bytes(raw_email)
                
                analysis = analyze_single_email(msg, uid.decode())
                results["emails"].append(analysis)
                results["total_analyzed"] += 1
                
                if analysis["severity"] not in ["clean", "low"]:
                    results["suspicious_count"] += 1
            
            except Exception:
                continue
        
        mail.logout()
    
    except imaplib.IMAP4.error as e:
        results["status"] = "error"
        results["error"] = f"Error IMAP: {str(e)}"
    except ConnectionRefusedError:
        results["status"] = "error"
        results["error"] = f"No se pudo conectar a {host}:{port}"
    except Exception as e:
        results["status"] = "error"
        results["error"] = str(e)
    
    return results
