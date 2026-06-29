# OT-Radar EC 🛡️

**Dashboard de Visibilidad de Activos OT para Infraestructura Crítica del Ecuador**

![Python](https://img.shields.io/badge/Python-3.13-blue)
![Flask](https://img.shields.io/badge/Flask-3.1-green)
![License](https://img.shields.io/badge/License-MIT-teal)
![Status](https://img.shields.io/badge/Status-Prototype-orange)

---

## ¿Qué es OT-Radar EC?

OT-Radar EC es un prototipo de investigación desarrollado como proyecto 
académico en la Maestría en Ciberseguridad de la UEES (Universidad de 
Espíritu Santo, Ecuador).

Demuestra la viabilidad técnica de un sistema de visibilidad de activos 
OT/SCADA para el sector público ecuatoriano usando exclusivamente 
herramientas open source — costo en licencias: $0.

---

## El Problema

Ecuador registró más de 12 millones de ciberataques en 2024 (+30% vs 2023).
La mayoría de instituciones públicas con infraestructura crítica 
(energía, agua, telecomunicaciones) no tienen visibilidad de sus 
activos OT ni monitoreo de protocolos industriales expuestos.

---

## ¿Qué hace?

- 🔍 **Descubrimiento de activos** — Escaneo pasivo con Nmap detectando 
  dispositivos OT en red (PLCs, RTUs, HMIs)
- ⚠️ **Evaluación de riesgo** — Asset Risk Score automático basado en 
  protocolo, puerto expuesto y tipo de dispositivo
- 🚨 **Alertas de vulnerabilidad** — Detección de protocolos inseguros 
  (Modbus sin auth, DNP3 sin cifrado, Telnet, HTTP sin TLS)
- 📊 **Dashboard en tiempo real** — Visualización de activos, topología 
  de red y distribución de riesgo
- 📋 **Sectores monitorizados** — CELEC EP (energía), EPMAPS (agua), 
  CNT EP (telecomunicaciones)

---

## Stack Tecnológico

| Componente | Tecnología |
|---|---|
| Backend | Python 3.13 + Flask |
| Base de datos | SQLite |
| Escaneo de red | Nmap + python-nmap |
| Frontend | HTML + Bootstrap + Chart.js |
| Protocolos detectados | Modbus, DNP3, S7Comm, IEC-104, EtherNet/IP, OPC-UA |

---

## Instalación

### Requisitos
- Python 3.8+
- Nmap instalado en el sistema
- Windows / Linux / macOS

### Pasos

```bash
# 1. Clonar el repositorio
git clone https://github.com/TU-USUARIO/OT-Radar-EC.git
cd OT-Radar-EC

# 2. Crear entorno virtual
python -m venv venv

# Windows
venv\Scripts\activate

# Linux/Mac
source venv/bin/activate

# 3. Instalar dependencias
pip install -r requirements.txt

# 4. Ejecutar
python app.py

# 5. Abrir en el navegador
# http://localhost:5000
```

---

## Uso

1. Abrir `http://localhost:5000` en el navegador
2. El dashboard carga automáticamente con datos de demostración
3. Presionar **INICIAR ESCANEO** para escanear la red real
4. Los dispositivos descubiertos aparecen en el inventario con su Risk Score

---

## Marco Normativo

Este proyecto está alineado con:

- **LOPDP** — Ley Orgánica de Protección de Datos Personales (Ecuador)
- **Decreto Ejecutivo 1017** — Sistema Nacional de Ciberseguridad
- **EGSI v3.0** — Esquema Gubernamental de Seguridad de la Información
- **NIST SP 800-82** — Guide to ICS Security
- **IEC 62443** — Industrial Cybersecurity Standard

---

## Estado del Proyecto

Este es un **prototipo de investigación** — no un producto listo para 
producción. El objetivo es demostrar la viabilidad técnica y abrir la 
conversación sobre la necesidad de herramientas de este tipo en el 
sector público ecuatoriano.

### Contribuciones bienvenidas
- Integración con NVD API para CVEs específicas por firmware
- Soporte para más protocolos OT (PROFINET, EtherCAT)
- Módulo de reportes PDF alineado con EGSI v3.0
- Despliegue en Docker para facilitar instalación

---

## Autor

**Leonardo Emilio Chica**  
Maestría en Ciberseguridad — UEES, Ecuador  

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-blue)](https://linkedin.com/in/leonardo-chica)

---

## Conexión con FRIC-EC

Este proyecto es el complemento práctico del 
**FRIC-EC** (Framework de Respuesta a Incidentes y Ciberinteligencia 
para el Sector Público del Ecuador) — también disponible en LinkedIn.

---

## Licencia

MIT License — libre para usar, modificar y distribuir.