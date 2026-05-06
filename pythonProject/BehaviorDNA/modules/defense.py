from datetime import datetime


def choisir_defense(prediction, confiance, cluster=None, score_anomalie=None):
    """
    Défense intelligente basée sur 3 paramètres combinés :
    - prediction  : prochaine action prédite par le LSTM
    - confiance   : score de confiance du LSTM
    - cluster     : famille détectée par DBSCAN
    - score_anomalie : score de l'autoencoder
    """
    # Ajuster la confiance avec le score d'anomalie si disponible
    if score_anomalie is not None:
        confiance_effective = (confiance + score_anomalie) / 2
    else:
        confiance_effective = confiance

    if confiance_effective < 55:
        return {
            'action':      'SURVEILLANCE',
            'description': 'Confiance insuffisante — surveillance passive activée',
            'niveau':      'faible',
            'couleur':     '#00d4ff',
            'timestamp':   datetime.now().strftime('%H:%M:%S'),
            'prediction':  prediction,
            'confiance':   round(confiance_effective, 1)
        }

    # Aggraver la réponse si cluster dangereux confirmé
    clusters_dangereux = ['Ransomware', 'Groupes APT', 'DoS', 'U2R']
    niveau_cluster = 'critique' if cluster in clusters_dangereux else 'normal'

    regles = {
        'CONNEXION_NORMALE':    ('AUCUNE',     'Trafic sain — aucune action requise',              'ok',       '#00ff9d'),
        'SCAN_PORTS':           ('HONEYPOT',   'Redirection honeypot — observation du comportement','moyen',   '#a855f7'),
        'BRUTE_FORCE':          ('TARPIT',     'Ralentissement forcé ×30 — brute force neutralisé','moyen',   '#ffaa00'),
        'LOGIN_REUSSI':         ('BLOCAGE_IP', 'Blocage immédiat + alerte administrateur',         'critique','#ff3b5c'),
        'TELECHARGEMENT_OUTIL': ('BLOCAGE_IP', 'Blocage IP + coupure connexion active',            'critique','#ff3b5c'),
        'ESCALADE_PRIVILEGES':  ('ISOLATION',  'Isolation segment réseau + forensique',            'critique','#ff3b5c'),
        'EXFILTRATION':         ('ISOLATION',  'Coupure réseau + rapport forensique automatique',  'critique','#ff3b5c'),
        'CHIFFREMENT':          ('ROLLBACK',   'Restauration snapshot propre en urgence',          'critique','#ff3b5c'),
    }

    action, desc, niveau, couleur = regles.get(
        prediction,
        ('SURVEILLANCE', 'Comportement inconnu — monitoring actif', 'faible', '#00d4ff')
    )

    # Si cluster dangereux → escalader le niveau
    if niveau_cluster == 'critique' and niveau == 'moyen':
        niveau = 'critique'
        couleur = '#ff3b5c'
        desc += ' [ESCALADÉ — cluster dangereux confirmé]'

    return {
        'action':      action,
        'description': desc,
        'niveau':      niveau,
        'couleur':     couleur,
        'timestamp':   datetime.now().strftime('%H:%M:%S'),
        'prediction':  prediction,
        'confiance':   round(confiance_effective, 1)
    }


def generer_rapport(ip, prediction, confiance, defense):
    """Génère un rapport forensique texte"""
    ligne = '─' * 42
    return f"""
╔══════════════════════════════════════════╗
║      RAPPORT FORENSIQUE — BehaviorDNA   ║
╚══════════════════════════════════════════╝

  Timestamp    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
  IP Source    : {ip}
  Prédiction   : {prediction}
  Confiance    : {confiance}%

{ligne}

  Défense      : {defense['action']}
  Description  : {defense['description']}
  Niveau       : {defense['niveau'].upper()}

{ligne}
  Généré automatiquement par BehaviorDNA v2.0
"""