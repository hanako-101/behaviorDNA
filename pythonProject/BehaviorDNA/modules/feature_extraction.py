import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, MinMaxScaler
import pickle
import os

COLONNES = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
    'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
    'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
    'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login',
    'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
    'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
    'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate',
    'dst_host_same_src_port_rate', 'dst_host_srv_diff_host_rate',
    'dst_host_serror_rate', 'dst_host_srv_serror_rate',
    'dst_host_rerror_rate', 'dst_host_srv_rerror_rate', 'label', 'difficulty'
]

LABEL_MAP = {
    'normal':          'NORMAL',
    'neptune':         'DoS',
    'back':            'DoS',
    'land':            'DoS',
    'pod':             'DoS',
    'smurf':           'DoS',
    'teardrop':        'DoS',
    'ipsweep':         'Probe',
    'nmap':            'Probe',
    'portsweep':       'Probe',
    'satan':           'Probe',
    'ftp_write':       'R2L',
    'guess_passwd':    'R2L',
    'imap':            'R2L',
    'multihop':        'R2L',
    'phf':             'R2L',
    'spy':             'R2L',
    'warezclient':     'R2L',
    'warezmaster':     'R2L',
    'buffer_overflow': 'U2R',
    'loadmodule':      'U2R',
    'perl':            'U2R',
    'rootkit':         'U2R',
}

FEATURES_COLS = [
    'duration', 'protocol_type', 'service', 'flag',
    'src_bytes', 'dst_bytes', 'land', 'wrong_fragment', 'urgent',
    'hot', 'num_failed_logins', 'logged_in', 'num_compromised',
    'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
    'num_shells', 'num_access_files', 'is_host_login', 'is_guest_login',
    'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
    'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
    'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate',
    'dst_host_same_src_port_rate', 'dst_host_srv_diff_host_rate',
    'dst_host_serror_rate', 'dst_host_srv_serror_rate',
    'dst_host_rerror_rate', 'dst_host_srv_rerror_rate',
]

def charger_dataset(chemin='data/KDDTrain+.txt'):
    df = pd.read_csv(chemin, header=None, names=COLONNES)
    df.drop(columns=['difficulty'], inplace=True)
    df['label'] = df['label'].str.replace('.', '', regex=False).str.lower()
    df['label_categorie'] = df['label'].map(LABEL_MAP).fillna('Autre')
    print(f"✓ Dataset chargé : {len(df)} lignes")
    print(f"  Distribution : {df['label_categorie'].value_counts().to_dict()}")
    return df

def extraire_features(df):
    df = df.copy()

    # Encoder colonnes catégorielles
    encoders = {}
    for col in ['protocol_type', 'service', 'flag']:
        le = LabelEncoder()
        df[col] = le.fit_transform(df[col].astype(str))
        encoders[col] = le

    X = df[FEATURES_COLS].values.astype(np.float32)

    # Normalisation
    scaler = MinMaxScaler()
    X = scaler.fit_transform(X)

    # Labels
    le_label = LabelEncoder()
    y = le_label.fit_transform(df['label_categorie'])

    # Sauvegarder scaler et encoders pour réutilisation
    os.makedirs('models', exist_ok=True)
    pickle.dump(scaler, open('models/scaler.pkl', 'wb'))
    pickle.dump(encoders, open('models/encoders.pkl', 'wb'))
    pickle.dump(le_label, open('models/label_encoder.pkl', 'wb'))

    print(f"✓ Features extraites : {X.shape}")
    print(f"  Classes : {list(le_label.classes_)}")
    return X, y, le_label.classes_, scaler

def preparer_nouveau_log(valeurs_brutes):
    """
    Prépare un nouveau log pour la prédiction.
    valeurs_brutes : dict avec les features
    """
    scaler  = pickle.load(open('models/scaler.pkl', 'rb'))
    encoders = pickle.load(open('models/encoders.pkl', 'rb'))

    df = pd.DataFrame([valeurs_brutes])
    for col in ['protocol_type', 'service', 'flag']:
        if col in df.columns:
            le = encoders[col]
            df[col] = df[col].map(
                lambda x: le.transform([x])[0]
                if x in le.classes_ else 0
            )

    X = df[FEATURES_COLS].values.astype(np.float32)
    X = scaler.transform(X)
    return X