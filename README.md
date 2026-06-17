# 🛡️ CyberAudit Pro

**Herramienta de auditoría de seguridad empresarial** para detección de spyware, phishing, conexiones maliciosas y análisis forense de correos.

---

## ⚡ Instalación Rápida

```bash
# 1. Clonar repositorio
git clone https://github.com/TU_USUARIO/cyberaudit-pro.git
cd cyberaudit-pro

# 2. Instalar dependencias
pip install -r requirements.txt

# 3. Ejecutar (requiere Python 3.10+)
python app.py

# 4. Abrir en navegador
# http://localhost:5000
```

> **Recomendado:** Ejecutar con privilegios de administrador para acceso completo a procesos del sistema.

---

## 🔍 Capacidades de Detección

### Sistema
| Módulo | Qué detecta |
|---|---|
| **Procesos** | Firmas de RATs, keyloggers, miners, procesos desde rutas temporales, alto uso de CPU anómalo |
| **Red** | Puertos de backdoor (4444, 1337, 31337...), conexiones a IPs sospechosas, Tor, movimiento lateral |
| **Archivos** | Doble extensión (.pdf.exe), nombres de phishing con ext. ejecutables, archivos en directorios de riesgo |
| **Autostart** | Entradas de inicio automático inusuales en Linux/macOS/Windows |

### Email (IMAP)
| Análisis | Detalle |
|---|---|
| **SPF/DKIM/DMARC** | Verifica autenticación del servidor remitente |
| **Spoofing** | Reply-To ≠ From (redirección maliciosa) |
| **URLs** | Typosquatting, IPs en URLs, TLDs gratuitos, encoding excesivo |
| **Adjuntos** | Extensiones peligrosas (.exe, .vbs, .ps1, macros Office) |
| **Ingeniería social** | 40+ palabras clave de phishing en español e inglés |

---

## 🖥️ Dashboard

- **Resumen** — Score de riesgo global, hallazgos críticos, info del sistema
- **Procesos** — Tabla con opción de terminar procesos directamente
- **Red** — Conexiones anómalas con IP, puerto y proceso asociado
- **Archivos** — Archivos sospechosos con opción de enviar a cuarentena
- **Email** — Análisis IMAP con detalle por mensaje
- **Cuarentena** — Gestión de archivos aislados con opción de restaurar
- **Log** — Registro de todas las acciones de la auditoría

---

## 🛡️ Remediación

```
Terminar proceso malicioso  →  Botón "Terminar" en la tabla de procesos
Aislar archivo sospechoso   →  Botón "Cuarentena" (mueve el archivo, no lo borra)
Restaurar desde cuarentena  →  Pestaña Cuarentena → Restaurar
Exportar reporte JSON       →  Botón "Generar Reporte" en la barra superior
Borrar resultados           →  Botón "Borrar Resultados" en la barra superior
```

---

## 📁 Estructura del Proyecto

```
cyberaudit/
├── app.py                   # Servidor Flask (API + rutas)
├── core/
│   ├── scanner.py           # Detección de amenazas del sistema
│   ├── email_analyzer.py    # Análisis de phishing en correos
│   └── cleaner.py           # Cuarentena, limpieza y reportes
├── templates/
│   └── dashboard.html       # UI web completa
├── reports/                 # Reportes JSON generados
├── quarantine/              # Archivos en cuarentena
├── audit.log                # Log de acciones
└── requirements.txt
```

---

## ⚙️ Servidores IMAP Comunes

| Proveedor | Host | Puerto | SSL |
|---|---|---|---|
| Gmail | imap.gmail.com | 993 | ✅ |
| Outlook/365 | outlook.office365.com | 993 | ✅ |
| Yahoo | imap.mail.yahoo.com | 993 | ✅ |
| Zoho | imap.zoho.com | 993 | ✅ |
| cPanel/hosting propio | mail.tudominio.com | 993 | ✅ |

> Para Gmail: activa "Acceso de aplicaciones menos seguras" o usa una **contraseña de aplicación** en Configuración de seguridad de Google.

---

## ⚠️ Aviso Legal

Esta herramienta está diseñada para **auditorías autorizadas**. Úsala únicamente en sistemas de tu propiedad o con autorización expresa por escrito. El uso no autorizado puede constituir un delito informático.

---

## 📄 Licencia

MIT License — Libre para uso comercial y privado con atribución.
