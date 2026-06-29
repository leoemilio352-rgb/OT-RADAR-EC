from flask import Flask, jsonify, render_template
from flask_cors import CORS
import sqlite3
import json
import nmap
import os
from datetime import datetime

app = Flask(__name__)
CORS(app)

# ── Base de datos ──────────────────────────────
def init_db():
    conn = sqlite3.connect('otradar.db')
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            hostname TEXT,
            protocol TEXT,
            port INTEGER,
            sector TEXT,
            device_type TEXT,
            risk_score INTEGER,
            status TEXT,
            last_seen TEXT
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_ip TEXT,
            title TEXT,
            description TEXT,
            severity TEXT,
            timestamp TEXT
        )
    ''')
    conn.commit()
    conn.close()

# ── Datos simulados OT Ecuador ─────────────────
def load_demo_data():
    conn = sqlite3.connect('otradar.db')
    c = conn.cursor()

    # Verificar si ya hay datos
    c.execute('SELECT COUNT(*) FROM assets')
    if c.fetchone()[0] > 0:
        conn.close()
        return

    assets = [
        ('192.168.100.11', 'PLC-01', 'Modbus/TCP', 502,
         'CELEC EP', 'PLC', 92, 'alert', datetime.now().isoformat()),
        ('192.168.100.23', 'RTU-03', 'DNP3', 20000,
         'EPMAPS', 'RTU', 74, 'online', datetime.now().isoformat()),
        ('192.168.100.47', 'PLC-07', 'S7Comm', 102,
         'CELEC EP', 'PLC', 88, 'alert', datetime.now().isoformat()),
        ('192.168.100.58', 'HMI-02', 'IEC-104', 2404,
         'CNT EP', 'HMI', 22, 'online', datetime.now().isoformat()),
        ('192.168.100.62', 'RTU-05', 'Modbus/TCP', 502,
         'EPMAPS', 'RTU', 61, 'online', datetime.now().isoformat()),
        ('192.168.100.10', 'SCADA-SRV', 'HTTP', 8080,
         'CELEC EP', 'Server', 45, 'online', datetime.now().isoformat()),
        ('192.168.100.71', 'PLC-02', 'Modbus/TCP', 502,
         'CELEC EP', 'PLC', 55, 'online', datetime.now().isoformat()),
        ('192.168.100.85', 'RTU-07', 'DNP3', 20000,
         'EPMAPS', 'RTU', 38, 'online', datetime.now().isoformat()),
        ('192.168.100.91', 'HMI-05', 'IEC-104', 2404,
         'CNT EP', 'HMI', 19, 'online', datetime.now().isoformat()),
    ]

    alerts = [
        ('192.168.100.11', 'Modbus sin autenticación',
         'Puerto 502 expuesto al segmento IT sin control de acceso',
         'critical', datetime.now().isoformat()),
        ('192.168.100.47', 'S7Comm expuesto sin firewall',
         'Siemens S7-300 accesible sin segmentación OT/IT',
         'critical', datetime.now().isoformat()),
        ('192.168.100.10', 'Panel SCADA sin TLS',
         'Interfaz web en puerto 8080 sin cifrado ni autenticación fuerte',
         'critical', datetime.now().isoformat()),
        ('192.168.100.23', 'DNP3 sin cifrado',
         'Protocolo DNP3 transmitiendo datos en texto claro',
         'high', datetime.now().isoformat()),
        ('192.168.100.62', 'Firmware desactualizado',
         'Versión 2.1.4 — disponible 3.0.1 — 4 CVEs conocidas',
         'high', datetime.now().isoformat()),
        ('192.168.100.91', 'Activo no inventariado',
         'Dispositivo nuevo detectado en red OT — puerto 44818',
         'medium', datetime.now().isoformat()),
        ('192.168.100.11', 'Sin respaldo de configuración',
         'Último respaldo hace 94 días — EGSI v3.0 Hito 67',
         'medium', datetime.now().isoformat()),
    ]

    c.executemany('''INSERT INTO assets
        (ip, hostname, protocol, port, sector, device_type,
         risk_score, status, last_seen) VALUES (?,?,?,?,?,?,?,?,?)''',
        assets)

    c.executemany('''INSERT INTO alerts
        (asset_ip, title, description, severity, timestamp)
        VALUES (?,?,?,?,?)''', alerts)

    conn.commit()
    conn.close()
# ── Escaneo real con Nmap ──────────────────────
def scan_network(network_range):
    os.environ['PATH'] = r'C:\Program Files (x86)\Nmap' + ';' + os.environ.get('PATH', '')
    nm = nmap.PortScanner()
    # Puertos OT más comunes
    ot_ports = '21,22,23,80,102,443,502,503,1089,1090,1091,' \
               '2222,4000,4840,9600,18245,18246,20000,44818,47808'

    print(f"[OT-Radar] Escaneando {network_range}...")
    nm.scan(hosts=network_range, arguments=f'-sV -p {ot_ports} --open -T4')

    conn = sqlite3.connect('otradar.db')
    c = conn.cursor()

    # Limpiar escaneos anteriores reales (mantener demos)
    c.execute("DELETE FROM assets WHERE sector='Red Local'")

    discovered = []
    for host in nm.all_hosts():
        if nm[host].state() == 'up':
            hostname = nm[host].hostname() or f'Device-{host.split(".")[-1]}'
            protocol = 'TCP'
            port_found = 0
            device_type = 'Unknown'

            # Detectar protocolo OT por puerto
            for proto in nm[host].all_protocols():
                for port in nm[host][proto].keys():
                    state = nm[host][proto][port]['state']
                    if state == 'open':
                        port_found = port
                        if port == 502:
                            protocol = 'Modbus/TCP'
                            device_type = 'PLC'
                        elif port == 20000:
                            protocol = 'DNP3'
                            device_type = 'RTU'
                        elif port == 102:
                            protocol = 'S7Comm'
                            device_type = 'PLC'
                        elif port == 2404:
                            protocol = 'IEC-104'
                            device_type = 'RTU'
                        elif port == 44818:
                            protocol = 'EtherNet/IP'
                            device_type = 'PLC'
                        elif port == 4840:
                            protocol = 'OPC-UA'
                            device_type = 'Server'
                        elif port == 80:
                            protocol = 'HTTP'
                            device_type = 'HMI'
                        elif port == 22:
                            protocol = 'SSH'
                            device_type = 'Server'
                        elif port == 23:
                            protocol = 'Telnet'
                            device_type = 'Device'
                        else:
                            protocol = f'TCP/{port}'
                            device_type = 'Device'
                        break

            # Calcular risk score básico
            risk = 20  # base
            if protocol in ['Modbus/TCP', 'DNP3', 'S7Comm', 'IEC-104']:
                risk = 85  # protocolo OT sin auth = crítico
            elif protocol == 'Telnet':
                risk = 90  # Telnet = crítico siempre
            elif protocol == 'HTTP':
                risk = 55
            elif protocol == 'SSH':
                risk = 25

            c.execute('''INSERT INTO assets
                (ip, hostname, protocol, port, sector,
                 device_type, risk_score, status, last_seen)
                VALUES (?,?,?,?,?,?,?,?,?)''',
                (host, hostname, protocol, port_found,
                 'Red Local', device_type, risk,
                 'online', datetime.now().isoformat()))

            discovered.append({
                'ip': host,
                'hostname': hostname,
                'protocol': protocol,
                'port': port_found,
                'risk_score': risk
            })

            # Generar alerta si es protocolo OT crítico
            if protocol in ['Modbus/TCP', 'DNP3', 'S7Comm', 'Telnet']:
                c.execute('''INSERT INTO alerts
                    (asset_ip, title, description, severity, timestamp)
                    VALUES (?,?,?,?,?)''',
                    (host,
                     f'{protocol} detectado en red',
                     f'Dispositivo {hostname} con protocolo {protocol} '
                     f'en puerto {port_found} sin autenticación verificada',
                     'critical',
                     datetime.now().isoformat()))

    conn.commit()
    conn.close()
    print(f"[OT-Radar] Escaneo completo: {len(discovered)} dispositivos encontrados")
    return discovered

# ── Rutas API ──────────────────────────────────
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/assets')
def get_assets():
    conn = sqlite3.connect('otradar.db')
    c = conn.cursor()
    c.execute('SELECT * FROM assets ORDER BY risk_score DESC')
    rows = c.fetchall()
    conn.close()
    assets = []
    for row in rows:
        assets.append({
            'id': row[0], 'ip': row[1], 'hostname': row[2],
            'protocol': row[3], 'port': row[4], 'sector': row[5],
            'device_type': row[6], 'risk_score': row[7],
            'status': row[8], 'last_seen': row[9]
        })
    return jsonify(assets)

@app.route('/api/alerts')
def get_alerts():
    conn = sqlite3.connect('otradar.db')
    c = conn.cursor()
    c.execute('SELECT * FROM alerts ORDER BY severity, timestamp DESC')
    rows = c.fetchall()
    conn.close()
    alerts = []
    for row in rows:
        alerts.append({
            'id': row[0], 'asset_ip': row[1], 'title': row[2],
            'description': row[3], 'severity': row[4],
            'timestamp': row[5]
        })
    return jsonify(alerts)

@app.route('/api/stats')
def get_stats():
    conn = sqlite3.connect('otradar.db')
    c = conn.cursor()
    c.execute('SELECT COUNT(*) FROM assets')
    total = c.fetchone()[0]
    c.execute('SELECT COUNT(*) FROM assets WHERE risk_score >= 70')
    critical = c.fetchone()[0]
    c.execute('SELECT COUNT(*) FROM assets WHERE risk_score >= 50 AND risk_score < 70')
    high = c.fetchone()[0]
    c.execute('SELECT COUNT(*) FROM assets WHERE risk_score >= 30 AND risk_score < 50')
    medium = c.fetchone()[0]
    c.execute('SELECT COUNT(*) FROM assets WHERE risk_score < 30')
    low = c.fetchone()[0]
    c.execute('SELECT AVG(risk_score) FROM assets')
    avg_risk = round(c.fetchone()[0] or 0)
    c.execute('SELECT COUNT(*) FROM alerts')
    total_alerts = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM alerts WHERE severity='critical'")
    critical_alerts = c.fetchone()[0]
    c.execute('SELECT COUNT(DISTINCT protocol) FROM assets')
    protocols = c.fetchone()[0]
    conn.close()
    return jsonify({
        'total_assets': total,
        'critical': critical,
        'high': high,
        'medium': medium,
        'low': low,
        'avg_risk': avg_risk,
        'total_alerts': total_alerts,
        'critical_alerts': critical_alerts,
        'protocols': protocols
    })

# ── Inicio ─────────────────────────────────────
@app.route('/api/scan', methods=['POST'])
def start_scan():
    import threading
    network = '192.168.100.0/24'
    thread = threading.Thread(target=scan_network, args=(network,))
    thread.daemon = True
    thread.start()
    return jsonify({
        'status': 'scanning',
        'network': network,
        'message': 'Escaneo iniciado en segundo plano'
    })
if __name__ == '__main__':
    init_db()
    load_demo_data()
    print("OT-Radar EC corriendo en http://localhost:5000")
    app.run(debug=True, port=5000)