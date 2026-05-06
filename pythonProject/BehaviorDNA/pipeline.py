"""
pipeline.py — Connecte tous les modules ensemble
"""
import numpy as np
import pickle
import os
from tensorflow import keras

from modules.feature_extraction import extraire_features, charger_dataset
from modules.autoencoder import calculer_score_anomalie
from modules.lstm_predictor import predire_prochaine_action, predire_par_regles
from modules.defense import choisir_defense

# Familles par index de cluster
FAMILLES = ['NORMAL', 'DoS', 'Probe', 'R2L', 'U2R']
FAMILLES_LISIBLES = {
    'NORMAL': 'Légitimes',
    'DoS':    'Attaque DoS',
    'Probe':  'Script Kiddies',
    'R2L':    'Groupes APT',
    'U2R':    'Ransomware'
}


def charger_modeles():
    """Charge tous les modèles entraînés"""
    modeles = {}
    try:
        modeles['autoencoder'] = keras.models.load_model(
            'models/autoencoder.keras')
        modeles['encodeur'] = keras.models.load_model('models/encodeur.keras')
        modeles['lstm'] = keras.models.load_model('models/lstm.keras')
        modeles['scaler'] = pickle.load(open('models/scaler.pkl', 'rb'))
        modeles['le_label'] = pickle.load(
            open('models/label_encoder.pkl', 'rb'))
        modeles['pret'] = True
        print("✓ Tous les modèles chargés")
    except Exception as e:
        print(f"⚠ Modèles non trouvés ({e}) — mode démo activé")
        modeles['pret'] = False
    return modeles


def detect_groupe_from_sequence(sequence_texte):
    """
    Détecte le groupe d'attaque basé sur les patterns d'actions.
    Utilise la heuristique pour mapper actions → groupes connus.
    """
    if isinstance(sequence_texte, str):
        sequence_texte = [sequence_texte]
    
    actions = set(sequence_texte) if sequence_texte else set()
    
    # Heuristiques de détection
    # U2R (Ransomware): Privilege escalation + encryption
    if 'ESCALADE_PRIVILEGES' in actions and 'CHIFFREMENT' in actions:
        return 'U2R'
    
    # R2L (APT): Brute force + successful login + exfiltration/lateral movement
    if ('BRUTE_FORCE' in actions or 'LOGIN_REUSSI' in actions) and \
       ('EXFILTRATION' in actions or 'ESCALADE_PRIVILEGES' in actions):
        return 'R2L'
    
    # Probe (Script Kiddies): Scanning + tool download
    if 'SCAN_PORTS' in actions and 'TELECHARGEMENT_OUTIL' in actions:
        return 'Probe'
    
    # Just scanning without login attempts
    if 'SCAN_PORTS' in actions:
        return 'Probe'
    
    # DoS patterns: High data transfer without login
    if 'EXFILTRATION' in actions and 'LOGIN_REUSSI' not in actions:
        return 'DoS'
    
    # Default: normal
    return 'NORMAL'


def analyser_sequence(sequence_texte, ip_source='0.0.0.0', modeles=None):
    """
    Analyse complète d'une séquence d'actions.
    Retourne tous les résultats pour le dashboard.
    """
    if modeles is None or not modeles.get('pret'):
        # Mode démo — utilise les règles simples + détection de groupe
        prediction, confiance = predire_par_regles(sequence_texte)
        groupe = detect_groupe_from_sequence(sequence_texte)
        groupe_lisible = FAMILLES_LISIBLES.get(groupe, groupe)
        defense = choisir_defense(prediction, confiance)
        return {
            'prediction':      prediction,
            'confiance':       confiance,
            'score_anomalie':  50,
            'groupe':          groupe,
            'groupe_lisible':  groupe_lisible,
            'defense':         defense,
            'mode':            'demo'
        }

    # Mode réel — tous les modèles sont chargés
    try:
        # 1. Prédiction LSTM
        prediction, confiance = predire_prochaine_action(sequence_texte)

        # 2. Score d'anomalie autoencoder
        n_features = 39
        X_dummy = np.zeros((1, n_features), dtype=np.float32)

        # Encoder la séquence dans le vecteur
        ACTION_FEATURES = {
            'SCAN_PORTS':           {'src_bytes': 0.1, 'dst_bytes': 0.0, 'serror_rate': 0.8, 'count': 0.9},
            'BRUTE_FORCE':          {'src_bytes': 0.2, 'num_failed_logins': 0.9, 'dst_bytes': 0.1, 'count': 1.0},
            'LOGIN_REUSSI':         {'logged_in': 1.0, 'src_bytes': 0.4, 'dst_bytes': 0.3},
            'TELECHARGEMENT_OUTIL': {'src_bytes': 0.8, 'dst_bytes': 0.9, 'logged_in': 1.0},
            'ESCALADE_PRIVILEGES':  {'root_shell': 1.0, 'su_attempted': 1.0, 'num_root': 0.8},
            'EXFILTRATION':         {'src_bytes': 1.0, 'dst_bytes': 1.0, 'num_compromised': 0.9},
            'CHIFFREMENT':          {'src_bytes': 1.0, 'dst_bytes': 1.0, 'num_file_creations': 0.9},
            'CONNEXION_NORMALE':    {'src_bytes': 0.1, 'dst_bytes': 0.1, 'same_srv_rate': 0.9},
        }

        # Colonnes dans le même ordre que feature_extraction.py
        FEATURE_COLS = [
            'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
            'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
            'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
            'num_shells', 'num_access_files', 'is_host_login', 'is_guest_login',
            'count', 'srv_count', 'serror_rate', 'srv_serror_rate', 'rerror_rate',
            'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate', 'srv_diff_host_rate',
            'dst_host_count', 'dst_host_srv_count', 'dst_host_same_srv_rate',
            'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
            'dst_host_srv_diff_host_rate', 'dst_host_serror_rate',
            'dst_host_srv_serror_rate', 'dst_host_rerror_rate', 'dst_host_srv_rerror_rate'
        ]

        # Remplir X_dummy selon les actions détectées
        for action in sequence_texte:
            features = ACTION_FEATURES.get(action, {})
            for feat_name, val in features.items():
                if feat_name in FEATURE_COLS:
                    idx = FEATURE_COLS.index(feat_name)
                    X_dummy[0, idx] = max(X_dummy[0, idx], val)

        score_anomalie = calculer_score_anomalie(
            modeles['autoencoder'], X_dummy
        )

        # 3. Détecter le groupe depuis les embeddings
        embedding = modeles['encodeur'].predict(X_dummy, verbose=0)
        embeddings_2d = np.load('models/embeddings_2d.npy')
        labels_raw = np.load('models/labels.npy')

        # Trouver le cluster le plus proche
        distances = np.linalg.norm(embeddings_2d - embedding[0, :2], axis=1)
        idx_proche = np.argmin(distances)
        label_idx = labels_raw[idx_proche]
        groupe = modeles['le_label'].inverse_transform([label_idx])[0]
        groupe_lisible = FAMILLES_LISIBLES.get(groupe, groupe)

        # 4. Défense intelligente avec les 3 paramètres
        defense = choisir_defense(
            prediction, confiance, groupe, score_anomalie)

        return {
            'prediction':     prediction,
            'confiance':      confiance,
            'score_anomalie': score_anomalie,
            'groupe':         groupe,
            'groupe_lisible': groupe_lisible,
            'defense':        defense,
            'mode':           'reel'
        }

    except Exception as e:
        print(f"Erreur pipeline : {e}")
        prediction, confiance = predire_par_regles(sequence_texte)
        groupe = detect_groupe_from_sequence(sequence_texte)
        groupe_lisible = FAMILLES_LISIBLES.get(groupe, groupe)
        defense = choisir_defense(prediction, confiance)
        return {
            'prediction':     prediction,
            'confiance':      confiance,
            'score_anomalie': 50,
            'groupe':         groupe,
            'groupe_lisible': groupe_lisible,
            'defense':        defense,
            'mode':           'demo'
        }