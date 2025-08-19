from flask import Flask, render_template, request, jsonify, send_file
import requests
import json
import threading
import time
import os
from datetime import datetime
import subprocess
import tempfile
import random
import re

app = Flask(__name__)

# Proxy listesi (kısa ve güncel)
PROXY_LIST = [
    "49.49.185.249:8080", "67.43.228.251:28169", "36.110.115.118:9002",
    "103.175.238.110:8082", "23.247.136.248:80", "103.242.104.125:8080",
    "139.199.248.44:8080", "27.79.210.127:16000", "85.192.27.44:3128",
    "47.89.184.18:3128", "135.181.154.225:80", "72.10.164.178:13921"
]

# User-Agent listesi
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X) AppleWebKit/605.1.15",
    "Mozilla/5.0 (Android 13; Mobile; rv:109.0) Gecko/109.0 Firefox/109.0"
]

def check_site_status(url, proxy=None, timeout=10):
    """Site durumunu kontrol et"""
    try:
        headers = {
            'User-Agent': random.choice(USER_AGENTS),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1',
        }
        
        proxies = {}
        if proxy:
            proxies = {
                'http': f'http://{proxy}',
                'https': f'http://{proxy}'
            }
        
        response = requests.get(
            url, 
            headers=headers, 
            proxies=proxies, 
            timeout=timeout,
            allow_redirects=True,
            verify=False
        )
        
        return {
            'status': 'online',
            'status_code': response.status_code,
            'response_time': response.elapsed.total_seconds(),
            'content_length': len(response.content),
            'headers': dict(response.headers),
            'final_url': response.url
        }
        
    except requests.exceptions.RequestException as e:
        return {
            'status': 'offline',
            'error': str(e)
        }

def scan_ports(target, ports=[80, 443, 8080, 8000]):
    """Port taraması yap"""
    results = []
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((target, port))
            sock.close()
            
            results.append({
                'port': port,
                'status': 'open' if result == 0 else 'closed',
                'service': get_service_name(port)
            })
        except:
            results.append({
                'port': port,
                'status': 'error',
                'service': 'unknown'
            })
    return results

def get_service_name(port):
    """Port numarasına göre servis adı döndür"""
    services = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
        53: 'DNS', 80: 'HTTP', 110: 'POP3', 143: 'IMAP',
        443: 'HTTPS', 993: 'IMAPS', 995: 'POP3S',
        3306: 'MySQL', 5432: 'PostgreSQL', 27017: 'MongoDB',
        8000: 'HTTP-Alt', 8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt'
    }
    return services.get(port, 'Unknown')

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/check', methods=['POST'])
def check_site():
    data = request.json
    url = data.get('url', '').strip()
    
    if not url:
        return jsonify({'error': 'URL gerekli'}), 400
    
    # URL formatını düzelt
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    # Ana site kontrolü
    result = {
        'url': url,
        'timestamp': datetime.now().isoformat(),
        'basic_check': check_site_status(url),
        'proxy_checks': [],
        'port_scan': []
    }
    
    # Proxy üzerinden kontroller
    for proxy in PROXY_LIST[:3]:  # İlk 3 proxy
        proxy_result = check_site_status(url, proxy)
        result['proxy_checks'].append({
            'proxy': proxy,
            'result': proxy_result
        })
        time.sleep(0.5)  # Rate limiting
    
    # Domain çözümleme
    try:
        domain = url.split('//')[-1].split('/')[0]
        ip_address = socket.gethostbyname(domain)
        result['domain_info'] = {
            'domain': domain,
            'ip_address': ip_address,
            'ports': scan_ports(ip_address)
        }
    except Exception as e:
        result['domain_info'] = {'error': str(e)}
    
    return jsonify(result)

@app.route('/batch-check', methods=['POST'])
def batch_check():
    data = request.json
    urls = data.get('urls', [])
    
    if not urls:
        return jsonify({'error': 'URL listesi gerekli'}), 400
    
    results = []
    for url in urls:
        url = url.strip()
        if url:
            if not url.startswith(('http://', 'https://')):
                url = 'https://' + url
            
            result = check_site_status(url)
            results.append({
                'url': url,
                'result': result,
                'timestamp': datetime.now().isoformat()
            })
            time.sleep(1)  # Rate limiting
    
    return jsonify({'results': results})

@app.route('/export', methods=['POST'])
def export_results():
    data = request.json
    results = data.get('results', [])
    
    # CSV formatında export
    csv_data = "URL,Status,Status Code,Response Time,Content Length\n"
    for result in results:
        url = result['url']
        res = result['result']
        if res['status'] == 'online':
            csv_data += f"{url},{res['status']},{res['status_code']},{res['response_time']},{res['content_length']}\n"
        else:
            csv_data += f"{url},{res['status']},N/A,N/A,N/A\n"
    
    # Geçici dosya oluştur
    temp_file = tempfile.NamedTemporaryFile(delete=False, suffix='.csv')
    temp_file.write(csv_data.encode('utf-8'))
    temp_file.close()
    
    return send_file(
        temp_file.name,
        as_attachment=True,
        download_name='site_check_results.csv',
        mimetype='text/csv'
    )

if __name__ == '__main__':
    import socket
    app.run(debug=True, host='0.0.0.0', port=3000)
