"""
BehaviorDNA Pro - Serveur Flask avec WebSockets
Utilise tes modules existants
"""

from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
from datetime import datetime
import threading
import time
import re
import os
import sys

# Import de TES modules
from modules.lstm_predictor import predire_prochaine_action, predire_par_regles
from modules.defense import choisir_defense, generer_rapport
from modules.clustering import simuler_clusters_demo, charger_et_afficher_vrais_clusters
from pipeline import charger_modeles, analyser_sequence

app = Flask(__name__)
app.config['SECRET_KEY'] = 'behavior_dna_secret'
socketio = SocketIO(app, cors_allowed_origins="*")

# Chargement de TES modèles
modeles = charger_modeles()

# Patterns de détection pour logs réels
ATTACK_PATTERNS = {
    'SCAN_PORTS': [r'nmap', r'port scan', r'syn scan', r'portscan', r'scan detected'],
    'BRUTE_FORCE': [r'failed password', r'invalid password', r'authentication failure', r'brute force', r'too many failures'],
    'LOGIN_REUSSI': [r'Accepted password', r'Successful login', r'session opened', r'authenticated'],
    'TELECHARGEMENT_OUTIL': [r'wget', r'curl.*http', r'download', r'fetching'],
    'ESCALADE_PRIVILEGES': [r'sudo', r'su root', r'privilege escalation', r'elevated'],
    'EXFILTRATION': [r'exfil', r'upload.*external', r'data leak', r'sending.*data'],
    'CHIFFREMENT': [r'encrypt', r'ransomware', r'crypto', r'locker']
}

KILL_CHAIN = ['Normal', 'Scan Ports', 'Brute Force', 'Login', 'Tool Download', 'Privilege Escalation', 'Exfiltration', 'Encryption']

# Stockage en mémoire
alert_history = []
threat_scores = []
live_logs = []

def extraire_ip(texte):
    match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', texte)
    return match.group(0) if match else 'unknown'

def analyser_log_texte(content):
    """Analyse un texte de log avec TES patterns"""
    detections = []
    for line in content.split('\n'):
        if not line.strip():
            continue
        line_lower = line.lower()
        ip = extraire_ip(line)
        for atype, patterns in ATTACK_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, line_lower):
                    detections.append({
                        'type': atype,
                        'ip': ip,
                        'raw': line[:150]
                    })
                    break
    return detections

# Routes
@app.route('/')
def index():
    return render_template('dashboard.html')

@app.route('/api/analyze', methods=['POST'])
def analyze():
    """Analyse via TES modules"""
    data = request.json
    sequence = data.get('sequence', ['CONNEXION_NORMALE'])
    ip = data.get('ip', 'unknown')
    
    # Utilise TON analyseur
    result = analyser_sequence(sequence, ip, modeles)
    
    # Ajoute le score de risque
    risk_map = {
        'SCAN_PORTS': 25, 'BRUTE_FORCE': 55, 'LOGIN_REUSSI': 65,
        'TELECHARGEMENT_OUTIL': 75, 'ESCALADE_PRIVILEGES': 85,
        'EXFILTRATION': 92, 'CHIFFREMENT': 98, 'CONNEXION_NORMALE': 5
    }
    risk = max([risk_map.get(a, 10) for a in sequence], default=10)
    risk = min(risk + len(sequence) * 5, 100)
    result['risk'] = risk
    result['ip'] = ip
    
    # Sauvegarde
    alert_history.insert(0, {
        'time': datetime.now().strftime('%H:%M:%S'),
        'risk': risk,
        'group': result.get('groupe_lisible', 'Unknown'),
        'prediction': result.get('prediction', '—'),
        'ip': ip
    })
    threat_scores.append(risk)
    live_logs.insert(0, {
        'time': datetime.now().strftime('%H:%M:%S'),
        'type': sequence[-1] if sequence else 'CONNEXION_NORMALE',
        'ip': ip,
        'severity': 'critical' if risk > 80 else 'warning' if risk > 40 else 'info'
    })
    
    # Garder seulement les 50 derniers
    while len(alert_history) > 50:
        alert_history.pop()
    while len(threat_scores) > 100:
        threat_scores.pop(0)
    while len(live_logs) > 30:
        live_logs.pop()
    
    # Émettre via WebSocket
    socketio.emit('new_alert', {
        'time': datetime.now().strftime('%H:%M:%S'),
        'risk': risk,
        'type': sequence[-1] if sequence else 'CONNEXION_NORMALE',
        'ip': ip
    })
    
    return jsonify(result)

@app.route('/api/upload-log', methods=['POST'])
def upload_log():
    """Upload et analyse de fichier log"""
    if 'file' not in request.files:
        return jsonify({'error': 'No file'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'Empty'}), 400
    
    content = file.read().decode('utf-8', errors='ignore')
    detections = analyser_log_texte(content)
    
    if detections:
        sequence = list(set([d['type'] for d in detections]))[:5]
        ip = detections[0]['ip']
        
        result = analyser_sequence(sequence, ip, modeles)
        risk_map = {
            'SCAN_PORTS': 25,
            'BRUTE_FORCE': 55,
            'LOGIN_REUSSI': 65,
            'TELECHARGEMENT_OUTIL': 75,
            'ESCALADE_PRIVILEGES': 85,
            'EXFILTRATION': 92,
            'CHIFFREMENT': 98,
            'CONNEXION_NORMALE': 5,
        }
        # Compute risk from detected attack types and increase with attack chain depth.
        risk = max([risk_map.get(d['type'], 10) for d in detections], default=10)
        risk = min(risk + len(sequence) * 5, 100)
        result['risk'] = risk
        result['ip'] = ip
        
        return jsonify({
            'success': True,
            'detections': len(detections),
            'sequence': sequence,
            'analysis': result
        })
    
    return jsonify({'success': False, 'message': 'No threats detected'})

@app.route('/api/stats')
def get_stats():
    """Statistiques"""
    return jsonify({
        'total_alerts': len(alert_history),
        'current_risk': threat_scores[-1] if threat_scores else 0,
        'avg_risk': sum(threat_scores[-20:]) / min(len(threat_scores), 20) if threat_scores else 0,
        'model_loaded': modeles.get('pret', False)
    })

@app.route('/api/alerts')
def get_alerts():
    return jsonify(alert_history[:20])

@app.route('/api/live-logs')
def get_live_logs():
    return jsonify(live_logs[:20])

@app.route('/api/threat-history')
def get_threat_history():
    return jsonify(threat_scores[-30:])

@app.route('/api/clusters')
def get_clusters():
    try:
        fig = charger_et_afficher_vrais_clusters()
        return jsonify({'status': 'ok'})
    except:
        return jsonify({'status': 'demo'})

@socketio.on('connect')
def handle_connect():
    emit('connected', {'status': 'ok', 'time': datetime.now().isoformat()})

if __name__ == '__main__':
    print("""
    ╔══════════════════════════════════════════════════════════════╗
    ║                                                              ║
    ║     ██████╗ ███████╗██╗  ██╗ █████╗ ██╗   ██╗██╗ ██████╗     ║
    ║     ██╔══██╗██╔════╝██║  ██║██╔══██╗██║   ██║██║██╔═══██╗    ║
    ║     ██████╔╝█████╗  ███████║███████║██║   ██║██║██║   ██║    ║
    ║     ██╔══██╗██╔══╝  ██╔══██║██╔══██║██║   ██║██║██║   ██║    ║
    ║     ██████╔╝███████╗██║  ██║██║  ██║╚██████╔╝██║╚██████╔╝    ║
    ║     ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝ ╚═════╝     ║
    ║                                                              ║
    ║         BEHAVIOR DNA PRO - Enterprise SOC Platform          ║
    ║                                                              ║
    ║     🚀 Serveur démarré sur http://localhost:5000             ║
    ║     📡 WebSocket activé pour temps réel                      ║
    ║     🧬 Modèles ML: { 'LSTM': '✓', 'Autoencoder': '✓' if modeles.get('pret') else '⚠️ Demo' }
    ║                                                              ║
    ╚══════════════════════════════════════════════════════════════╝
    """)
    socketio.run(app, host='0.0.0.0', port=5000, debug=True)