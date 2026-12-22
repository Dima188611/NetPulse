import subprocess
import re
import socket
import threading
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from flask import Flask, jsonify, render_template_string

app = Flask(__name__)

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    445: "SMB (Windows/NAS)",
    554: "RTSP (Камера)",
    3389: "RDP",
    8080: "HTTP-Alt",
    9100: "Принтер"
}

scan_results = []
is_scanning = False
scan_progress = 0
local_subnet = ""
my_local_ip = ""

def get_local_ip_and_subnet():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = '192.168.1.1'
    finally:
        s.close()
    subnet = '.'.join(ip.split('.')[:3])
    return ip, subnet

def ping_host(ip):
    cmd = ["ping", "-n", "4", "-w", "350", ip]
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    
    try:
        output = subprocess.check_output(cmd, startupinfo=startupinfo, stderr=subprocess.STDOUT).decode('cp866', errors='ignore')
    except subprocess.CalledProcessError as e:
        output = e.output.decode('cp866', errors='ignore')

    loss_match = re.search(r'\((\d+)%', output)
    loss = int(loss_match.group(1)) if loss_match else 100

    if loss == 100:
        return None

    times = re.findall(r'[=<](\d+)\s*мс|[=<](\d+)\s*ms', output)
    latencies = [int(t[0] or t[1]) for t in times]
    avg_ping = round(sum(latencies) / len(latencies), 1) if latencies else 1

    return {"loss": loss, "ping": avg_ping}

def get_arp_table():
    arp_map = {}
    try:
        output = subprocess.check_output(["arp", "-a"]).decode('cp866', errors='ignore')
        for line in output.splitlines():
            match = re.search(r'(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2})', line)
            if match:
                arp_map[match.group(1)] = match.group(2).upper().replace('-', ':')
    except Exception:
        pass
    return arp_map

def check_ports_and_type(ip):
    open_ports = []
    open_services = []
    for port, name in COMMON_PORTS.items():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.12)
        if sock.connect_ex((ip, port)) == 0:
            open_ports.append(port)
            open_services.append(f"{port} ({name})")
        sock.close()

    device_type = "Устройство"
    icon = "💻"
    if ip.endswith(".1") or 53 in open_ports:
        device_type = "Роутер / Шлюз"
        icon = "🌐"
    elif 554 in open_ports:
        device_type = "IP-Камера"
        icon = "📹"
    elif 9100 in open_ports:
        device_type = "Принтер / МФУ"
        icon = "🖨️"
    elif 445 in open_ports or 3389 in open_ports:
        device_type = "ПК / Сервер Windows"
        icon = "🖥️"
    elif 22 in open_ports:
        device_type = "Linux / Сетевое устр."
        icon = "🐧"

    return open_services, device_type, icon

def get_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "Без имени"

def scan_single_ip(ip):
    global scan_progress
    ping_data = ping_host(ip)
    scan_progress += 1
    
    if not ping_data:
        return None

    hostname = get_hostname(ip)
    services, dev_type, icon = check_ports_and_type(ip)
    
    status = "OK"
    problem_desc = "Стабильное соединение"
    
    if ping_data["loss"] > 0:
        status = "CRITICAL"
        problem_desc = f"Потеря {ping_data['loss']}% пакетов! Возможен обрыв кабеля или сбой порта."
    elif ping_data["ping"] > 100:
        status = "WARNING"
        problem_desc = f"Критическая задержка ({ping_data['ping']} мс). Перегрузка канала или слабый Wi-Fi."
    elif ping_data["ping"] > 40:
        status = "WARNING"
        problem_desc = f"Повышенный пинг ({ping_data['ping']} мс)."

    return {
        "ip": ip,
        "hostname": hostname,
        "mac": "Определяется...",
        "ping": ping_data["ping"],
        "loss": ping_data["loss"],
        "services": services if services else ["Базовые порты закрыты"],
        "device_type": dev_type,
        "icon": icon,
        "status": status,
        "problem": problem_desc
    }

def run_network_scan():
    global scan_results, is_scanning, local_subnet, scan_progress, my_local_ip
    is_scanning = True
    scan_progress = 0
    my_local_ip, subnet = get_local_ip_and_subnet()
    local_subnet = f"{subnet}.0/24"
    
    ips = [f"{subnet}.{i}" for i in range(1, 255)]
    found = []
    
    with ThreadPoolExecutor(max_workers=60) as executor:
        results = executor.map(scan_single_ip, ips)
        for res in results:
            if res:
                if res["ip"] == my_local_ip:
                    res["hostname"] += " (Ваш ПК)"
                    res["icon"] = "🏠"
                found.append(res)

    arp_table = get_arp_table()
    for item in found:
        item["mac"] = arp_table.get(item["ip"], "За маршрутизатором")

    priority = {"CRITICAL": 0, "WARNING": 1, "OK": 2}
    found.sort(key=lambda x: (priority[x["status"]], int(x["ip"].split('.')[-1])))
    
    scan_results = found
    is_scanning = False

HTML_DASHBOARD = """<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NetPulse — Дашборд диагностики сети</title>
    <style>
        :root {
            --bg-main: #0b0f19;
            --bg-card: #131a2a;
            --bg-hover: #1b2438;
            --border: #232d42;
            --text-main: #f1f5f9;
            --text-muted: #94a3b8;
            --accent: #3b82f6;
            --accent-hover: #2563eb;
            --ok: #10b981;
            --warn: #f59e0b;
            --crit: #ef4444;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
            background: var(--bg-main);
            color: var(--text-main);
            padding: 24px;
            line-height: 1.5;
        }
        .container { max-width: 1380px; margin: 0 auto; }
        
        .navbar {
            display: flex; justify-content: space-between; align-items: center;
            background: var(--bg-card); border: 1px solid var(--border);
            padding: 18px 24px; border-radius: 14px; margin-bottom: 24px;
            flex-wrap: wrap; gap: 15px;
        }
        .brand { display: flex; align-items: center; gap: 12px; }
        .brand-logo {
            width: 40px; height: 40px; background: linear-gradient(135deg, #3b82f6, #06b6d4);
            border-radius: 10px; display: flex; align-items: center; justify-content: center;
            font-size: 20px; box-shadow: 0 4px 15px rgba(59, 130, 246, 0.35);
        }
        .brand h1 { font-size: 20px; font-weight: 700; letter-spacing: -0.3px; }
        .brand span { font-size: 13px; color: var(--text-muted); display: block; }
        
        .nav-actions { display: flex; gap: 12px; align-items: center; }
        .btn {
            padding: 10px 18px; border-radius: 8px; font-weight: 600; font-size: 14px;
            cursor: pointer; border: none; transition: all 0.2s; display: inline-flex; align-items: center; gap: 8px;
        }
        .btn-primary { background: var(--accent); color: #fff; box-shadow: 0 4px 12px rgba(59, 130, 246, 0.3); }
        .btn-primary:hover { background: var(--accent-hover); transform: translateY(-1px); }
        .btn-primary:disabled { background: #334155; cursor: not-allowed; box-shadow: none; transform: none; }
        .btn-outline { background: transparent; border: 1px solid var(--border); color: var(--text-main); }
        .btn-outline:hover { background: var(--bg-hover); }

        .progress-wrapper {
            background: var(--bg-card); border: 1px solid var(--border);
            border-radius: 10px; padding: 14px 20px; margin-bottom: 24px; display: none;
        }
        .progress-info { display: flex; justify-content: space-between; font-size: 13px; margin-bottom: 8px; color: var(--text-muted); }
        .progress-track { height: 8px; background: #1e293b; border-radius: 99px; overflow: hidden; }
        .progress-fill { height: 100%; width: 0%; background: linear-gradient(90deg, #3b82f6, #10b981); transition: width 0.3s ease; }

        .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 18px; margin-bottom: 24px; }
        .kpi-card {
            background: var(--bg-card); border: 1px solid var(--border);
            border-radius: 14px; padding: 20px; position: relative; overflow: hidden;
        }
        .kpi-title { font-size: 13px; color: var(--text-muted); font-weight: 500; text-transform: uppercase; letter-spacing: 0.5px; }
        .kpi-value { font-size: 32px; font-weight: 700; margin: 8px 0 4px; }
        .kpi-sub { font-size: 12px; color: var(--text-muted); }
        .kpi-indicator { position: absolute; right: 20px; top: 20px; width: 12px; height: 12px; border-radius: 50%; }

        .charts-grid { display: grid; grid-template-columns: 1fr 2fr; gap: 18px; margin-bottom: 24px; }
        @media (max-width: 900px) { .charts-grid { grid-template-columns: 1fr; } }
        .chart-card {
            background: var(--bg-card); border: 1px solid var(--border);
            border-radius: 14px; padding: 20px;
        }
        .chart-card h3 { font-size: 15px; margin-bottom: 16px; color: var(--text-main); font-weight: 600; }
        .chart-box { position: relative; height: 210px; width: 100%; display: flex; align-items: center; justify-content: center; }

        .bar-list { width: 100%; display: flex; flex-direction: column; gap: 12px; }
        .bar-row { display: flex; align-items: center; gap: 12px; font-size: 13px; }
        .bar-label { width: 120px; font-family: 'Consolas', monospace; color: #cbd5e1; white-space: nowrap; }
        .bar-track { flex: 1; height: 14px; background: #1e293b; border-radius: 6px; overflow: hidden; }
        .bar-fill { height: 100%; border-radius: 6px; transition: width 0.4s ease; }
        .bar-val { width: 65px; text-align: right; font-weight: 600; }

        .donut-wrap { display: flex; align-items: center; gap: 24px; }
        .donut-circle {
            width: 150px; height: 150px; border-radius: 50%;
            background: conic-gradient(#1e293b 0% 100%);
            display: flex; align-items: center; justify-content: center;
            position: relative;
        }
        .donut-inner {
            width: 102px; height: 102px; border-radius: 50%; background: var(--bg-card);
            display: flex; flex-direction: column; align-items: center; justify-content: center;
        }
        .donut-legend { display: flex; flex-direction: column; gap: 10px; font-size: 13px; color: var(--text-muted); }
        .legend-item { display: flex; align-items: center; gap: 8px; }
        .legend-dot { width: 10px; height: 10px; border-radius: 50%; }

        .table-card { background: var(--bg-card); border: 1px solid var(--border); border-radius: 14px; overflow: hidden; }
        .table-toolbar {
            padding: 18px 20px; border-bottom: 1px solid var(--border);
            display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
        }
        .filter-tabs { display: flex; gap: 8px; background: var(--bg-main); padding: 4px; border-radius: 8px; }
        .tab {
            padding: 6px 14px; border-radius: 6px; font-size: 13px; font-weight: 500;
            cursor: pointer; color: var(--text-muted); border: none; background: transparent;
        }
        .tab.active { background: var(--bg-card); color: var(--text-main); box-shadow: 0 2px 6px rgba(0,0,0,0.3); }

        .search-input {
            background: var(--bg-main); border: 1px solid var(--border); color: var(--text-main);
            padding: 8px 14px; border-radius: 8px; font-size: 13px; width: 260px; outline: none;
        }
        .search-input:focus { border-color: var(--accent); }

        .table-responsive { overflow-x: auto; }
        table { width: 100%; border-collapse: collapse; text-align: left; }
        th {
            padding: 14px 20px; font-size: 12px; text-transform: uppercase;
            color: var(--text-muted); background: rgba(15, 23, 42, 0.6); border-bottom: 1px solid var(--border);
        }
        td { padding: 14px 20px; border-bottom: 1px solid var(--border); font-size: 14px; vertical-align: middle; }
        tr:hover { background: var(--bg-hover); }
        tr.row-CRITICAL { background: rgba(239, 68, 68, 0.08); }
        tr.row-WARNING { background: rgba(245, 158, 11, 0.08); }

        .badge {
            padding: 4px 10px; border-radius: 99px; font-size: 11px; font-weight: 700;
            display: inline-flex; align-items: center; gap: 6px;
        }
        .badge-OK { background: rgba(16, 185, 129, 0.15); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.3); }
        .badge-WARNING { background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.3); }
        .badge-CRITICAL { background: rgba(239, 68, 68, 0.15); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.3); }

        .dev-cell { display: flex; align-items: center; gap: 10px; }
        .dev-icon { font-size: 20px; background: var(--bg-main); width: 36px; height: 36px; display: flex; align-items: center; justify-content: center; border-radius: 8px; }
        .mono { font-family: 'Consolas', monospace; font-size: 13px; color: #cbd5e1; }
        .port-tag {
            display: inline-block; background: var(--bg-main); border: 1px solid var(--border);
            padding: 2px 7px; border-radius: 5px; font-size: 11px; margin: 2px; color: var(--text-muted);
        }
    </style>
</head>
<body>
<div class="container">
    <div class="navbar">
        <div class="brand">
            <div class="brand-logo">📡</div>
            <div>
                <h1>NetPulse Monitor</h1>
                <span>Подсеть: <b id="subnetLabel">Определение...</b> • Ваш IP: <b id="myIpLabel">...</b></span>
            </div>
        </div>
        <div class="nav-actions">
            <button class="btn btn-outline" onclick="exportCSV()">📥 Скачать отчет (CSV)</button>
            <button class="btn btn-primary" id="scanBtn" onclick="startScan()">🔄 Сканировать сеть</button>
        </div>
    </div>

    <div class="progress-wrapper" id="progressWrapper">
        <div class="progress-info">
            <span>Сканирование узлов и проверка портов...</span>
            <span id="progressText">0%</span>
        </div>
        <div class="progress-track">
            <div class="progress-fill" id="progressFill"></div>
        </div>
    </div>

    <div class="kpi-grid">
        <div class="kpi-card">
            <div class="kpi-indicator" style="background: var(--accent);"></div>
            <div class="kpi-title">Активных устройств</div>
            <div class="kpi-value" id="kpiTotal">0</div>
            <div class="kpi-sub">Отвечают на ICMP-запросы</div>
        </div>
        <div class="kpi-card">
            <div class="kpi-indicator" style="background: var(--ok);"></div>
            <div class="kpi-title">Средний пинг по сети</div>
            <div class="kpi-value" id="kpiAvgPing">0 мс</div>
            <div class="kpi-sub">Норма до 40 мс</div>
        </div>
        <div class="kpi-card">
            <div class="kpi-indicator" style="background: var(--warn);"></div>
            <div class="kpi-title">Высокая задержка</div>
            <div class="kpi-value" id="kpiWarn" style="color: var(--warn);">0</div>
            <div class="kpi-sub">Устройства с пингом &gt; 40 мс</div>
        </div>
        <div class="kpi-card">
            <div class="kpi-indicator" style="background: var(--crit);"></div>
            <div class="kpi-title">Проблемные узлы</div>
            <div class="kpi-value" id="kpiCrit" style="color: var(--crit);">0</div>
            <div class="kpi-sub">Зафиксирована потеря пакетов</div>
        </div>
    </div>

    <div class="charts-grid">
        <div class="chart-card">
            <h3>Состояние оборудования</h3>
            <div class="chart-box">
                <div class="donut-wrap">
                    <div class="donut-circle" id="donutCircle">
                        <div class="donut-inner">
                            <span style="font-size:20px; font-weight:700;" id="donutTotal">0</span>
                            <span style="font-size:11px; color:var(--text-muted);">узлов</span>
                        </div>
                    </div>
                    <div class="donut-legend">
                        <div class="legend-item"><span class="legend-dot" style="background:var(--ok);"></span> Норма: <b id="legOk">0</b></div>
                        <div class="legend-item"><span class="legend-dot" style="background:var(--warn);"></span> Задержки: <b id="legWarn">0</b></div>
                        <div class="legend-item"><span class="legend-dot" style="background:var(--crit);"></span> Сбои: <b id="legCrit">0</b></div>
                    </div>
                </div>
            </div>
        </div>
        <div class="chart-card">
            <h3>ТОП-5 устройств с наибольшей задержкой (мс)</h3>
            <div class="chart-box">
                <div class="bar-list" id="latencyBars">
                    <div style="color:var(--text-muted); font-size:13px;">Ожидание данных сканирования...</div>
                </div>
            </div>
        </div>
    </div>

    <div class="table-card">
        <div class="table-toolbar">
            <div class="filter-tabs">
                <button class="tab active" onclick="setFilter('ALL', this)">Все узлы</button>
                <button class="tab" onclick="setFilter('PROBLEMS', this)">⚠️ Только с проблемами</button>
                <button class="tab" onclick="setFilter('OK', this)">✅ Стабильные</button>
            </div>
            <input type="text" class="search-input" id="searchInput" placeholder="Поиск по IP, имени или MAC..." oninput="renderTable()">
        </div>
        <div class="table-responsive">
            <table>
                <thead>
                    <tr>
                        <th>Статус</th>
                        <th>Устройство</th>
                        <th>IP и MAC-адрес</th>
                        <th>Отклик / Потери</th>
                        <th>Открытые службы</th>
                        <th>Заключение диагностики</th>
                    </tr>
                </thead>
                <tbody id="tableBody">
                    <tr><td colspan="6" style="text-align:center; padding:30px; color:var(--text-muted);">Ожидание запуска сканирования...</td></tr>
                </tbody>
            </table>
        </div>
    </div>
</div>

<script>
    let allResults = [];
    let currentFilter = 'ALL';

    function startScan() {
        document.getElementById('scanBtn').disabled = true;
        document.getElementById('progressWrapper').style.display = 'block';
        fetch('/scan', { method: 'POST' });
        setTimeout(pollStatus, 600);
    }

    function pollStatus() {
        fetch('/status')
            .then(r => r.json())
            .then(data => {
                document.getElementById('subnetLabel').innerText = data.subnet || '...';
                document.getElementById('myIpLabel').innerText = data.my_ip || '...';

                const pct = Math.min(100, Math.round((data.progress / 254) * 100));
                document.getElementById('progressFill').style.width = pct + '%';
                document.getElementById('progressText').innerText = pct + '%';

                if (data.results && data.results.length > 0) {
                    allResults = data.results;
                    updateDashboard();
                }

                if (data.scanning) {
                    setTimeout(pollStatus, 800);
                } else {
                    document.getElementById('scanBtn').disabled = false;
                    setTimeout(() => { document.getElementById('progressWrapper').style.display = 'none'; }, 1000);
                }
            });
    }

    function updateDashboard() {
        let ok = 0, warn = 0, crit = 0, pingSum = 0;
        allResults.forEach(item => {
            if (item.status === 'OK') ok++;
            if (item.status === 'WARNING') warn++;
            if (item.status === 'CRITICAL') crit++;
            pingSum += item.ping;
        });

        const total = allResults.length;
        const avgPing = total ? Math.round(pingSum / total) : 0;
        document.getElementById('kpiTotal').innerText = total;
        document.getElementById('kpiAvgPing').innerText = avgPing + ' мс';
        document.getElementById('kpiWarn').innerText = warn;
        document.getElementById('kpiCrit').innerText = crit;

        document.getElementById('donutTotal').innerText = total;
        document.getElementById('legOk').innerText = ok;
        document.getElementById('legWarn').innerText = warn;
        document.getElementById('legCrit').innerText = crit;

        if (total > 0) {
            const okPct = (ok / total) * 100;
            const warnPct = okPct + (warn / total) * 100;
            document.getElementById('donutCircle').style.background =
                `conic-gradient(#10b981 0% ${okPct}%, #f59e0b ${okPct}% ${warnPct}%, #ef4444 ${warnPct}% 100%)`;
        }

        const sortedByPing = [...allResults].sort((a, b) => b.ping - a.ping).slice(0, 5);
        const maxPing = sortedByPing.length ? Math.max(...sortedByPing.map(i => i.ping), 10) : 10;
        const barsContainer = document.getElementById('latencyBars');
        barsContainer.innerHTML = '';

        sortedByPing.forEach(item => {
            const widthPct = Math.max(5, Math.round((item.ping / maxPing) * 100));
            const color = item.status === 'CRITICAL' ? '#ef4444' : (item.status === 'WARNING' ? '#f59e0b' : '#3b82f6');
            barsContainer.innerHTML += `
                <div class="bar-row">
                    <div class="bar-label">${item.ip}</div>
                    <div class="bar-track"><div class="bar-fill" style="width:${widthPct}%; background:${color};"></div></div>
                    <div class="bar-val" style="color:${color};">${item.ping} мс</div>
                </div>
            `;
        });

        renderTable();
    }

    function setFilter(filter, btn) {
        currentFilter = filter;
        document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
        btn.classList.add('active');
        renderTable();
    }

    function renderTable() {
        const tbody = document.getElementById('tableBody');
        const query = document.getElementById('searchInput').value.toLowerCase();

        const filtered = allResults.filter(item => {
            if (currentFilter === 'PROBLEMS' && item.status === 'OK') return false;
            if (currentFilter === 'OK' && item.status !== 'OK') return false;
            return item.ip.includes(query) || item.hostname.toLowerCase().includes(query) || item.mac.toLowerCase().includes(query);
        });

        if (filtered.length === 0) {
            tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; padding:30px; color:var(--text-muted);">Устройства по заданному фильтру не найдены</td></tr>`;
            return;
        }

        tbody.innerHTML = '';
        filtered.forEach(item => {
            const statusText = item.status === 'OK' ? 'НОРМА' : (item.status === 'WARNING' ? 'ЗАДЕРЖКА' : 'СБОЙ');
            const servicesHtml = item.services.map(s => `<span class="port-tag">${s}</span>`).join('');

            const tr = document.createElement('tr');
            tr.className = 'row-' + item.status;
            tr.innerHTML = `
                <td><span class="badge badge-${item.status}">● ${statusText}</span></td>
                <td>
                    <div class="dev-cell">
                        <div class="dev-icon">${item.icon}</div>
                        <div>
                            <div style="font-weight:600;">${item.hostname}</div>
                            <div style="font-size:12px; color:var(--text-muted);">${item.device_type}</div>
                        </div>
                    </div>
                </td>
                <td>
                    <div class="mono" style="font-weight:600;">${item.ip}</div>
                    <div class="mono" style="font-size:12px; color:var(--text-muted);">${item.mac}</div>
                </td>
                <td>
                    <div><b>${item.ping} мс</b></div>
                    <div style="font-size:12px; color:${item.loss > 0 ? '#f87171' : 'var(--text-muted)'};">Потери: ${item.loss}%</div>
                </td>
                <td>${servicesHtml}</td>
                <td>${item.problem}</td>
            `;
            tbody.appendChild(tr);
        });
    }

    function exportCSV() {
        if (!allResults.length) return alert('Сначала выполните сканирование сети!');
        let csv = '\uFEFFСтатус;IP-адрес;Имя;Тип;MAC-адрес;Пинг (мс);Потери (%);Диагностика\n';
        allResults.forEach(r => {
            csv += `${r.status};${r.ip};${r.hostname};${r.device_type};${r.mac};${r.ping};${r.loss};"${r.problem}"\n`;
        });
        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = `network_report_${new Date().toISOString().slice(0,10)}.csv`;
        link.click();
    }

    window.onload = () => {
        startScan();
    };
</script>
</body>
</html>
"""

@app.route('/')
def index():
    return render_template_string(HTML_DASHBOARD)

@app.route('/scan', methods=['POST'])
def scan():
    if not is_scanning:
        threading.Thread(target=run_network_scan, daemon=True).start()
    return jsonify({"started": True})

@app.route('/status')
def status():
    return jsonify({
        "scanning": is_scanning,
        "progress": scan_progress,
        "subnet": local_subnet,
        "my_ip": my_local_ip,
        "results": scan_results
    })

if __name__ == '__main__':
    threading.Timer(1.2, lambda: webbrowser.open('http://127.0.0.1:5050')).start()
    app.run(host='127.0.0.1', port=5050, debug=False)
