import numpy as np
import os
from tensorflow import keras
from tensorflow.keras import layers

# Actions possibles dans une séquence d'attaque
ACTIONS = {
    0: 'CONNEXION_NORMALE',
    1: 'SCAN_PORTS',
    2: 'BRUTE_FORCE',
    3: 'LOGIN_REUSSI',
    4: 'TELECHARGEMENT_OUTIL',
    5: 'ESCALADE_PRIVILEGES',
    6: 'EXFILTRATION',
    7: 'CHIFFREMENT'
}
ACTIONS_INV = {v: k for k, v in ACTIONS.items()}

SEQ_LEN   = 5
N_ACTIONS = len(ACTIONS)


def construire_lstm():
    """LSTM qui prédit la prochaine action à partir d'une séquence"""
    model = keras.Sequential([
        layers.Input(shape=(SEQ_LEN, N_ACTIONS)),
        layers.LSTM(64, return_sequences=True),
        layers.Dropout(0.2),
        layers.LSTM(32),
        layers.Dropout(0.2),
        layers.Dense(N_ACTIONS, activation='softmax')
    ], name='lstm_predictor')

    model.compile(
        optimizer='adam',
        loss='categorical_crossentropy',
        metrics=['accuracy']
    )
    return model


def generer_donnees_entrainement(n_samples=2000):
    """
    Génère des séquences d'entraînement réalistes
    basées sur les chaînes d'attaque connues (kill chain).
    """
    # Chaînes d'attaque typiques
    chaines = [
        [0, 0, 0, 0, 0],  # Normal → Normal
        [1, 2, 3, 4, 5],  # Scan → BF → Login → Tool → Escalade
        [1, 2, 3, 5, 6],  # Scan → BF → Login → Escalade → Exfil
        [3, 4, 5, 6, 7],  # Login → Tool → Escalade → Exfil → Chiffrement
        [1, 1, 2, 2, 3],  # Scan répété → BF → Login
        [0, 1, 2, 3, 4],  # Normal → début attaque
    ]
    # Prochaine action pour chaque chaîne
    suivantes = [0, 6, 7, 7, 4, 5]

    X, y = [], []
    np.random.seed(42)
    for _ in range(n_samples):
        idx = np.random.randint(len(chaines))
        seq = chaines[idx]
        # Légère variation aléatoire
        seq_var = [max(0, min(N_ACTIONS-1, a + np.random.randint(-1, 2)))
                   for a in seq]
        suivante = suivantes[idx]

        # Encoder en one-hot
        X_seq = np.zeros((SEQ_LEN, N_ACTIONS))
        for i, a in enumerate(seq_var):
            X_seq[i, a] = 1
        y_one_hot = np.zeros(N_ACTIONS)
        y_one_hot[suivante] = 1

        X.append(X_seq)
        y.append(y_one_hot)

    return np.array(X), np.array(y)


def entrainer_lstm(epochs=30):
    """Entraîne et sauvegarde le modèle LSTM"""
    print("Génération des données d'entraînement...")
    X, y = generer_donnees_entrainement(3000)

    model = construire_lstm()
    early_stop = keras.callbacks.EarlyStopping(
        monitor='val_loss', patience=5, restore_best_weights=True
    )
    model.fit(
        X, y,
        epochs=epochs,
        batch_size=64,
        validation_split=0.15,
        callbacks=[early_stop],
        verbose=1
    )

    os.makedirs('models', exist_ok=True)
    model.save('models/lstm.keras')
    print("LSTM sauvegardé : models/lstm.keras")
    return model


def charger_lstm():
    """Charge le LSTM entraîné, l'entraîne si absent"""
    chemin = 'models/lstm.keras'
    if os.path.exists(chemin):
        return keras.models.load_model(chemin)
    print("Modèle absent — entraînement automatique...")
    return entrainer_lstm()


def predire_prochaine_action(sequence_texte):
    """
    Prédit la prochaine action à partir d'une liste de noms d'actions.
    Ex: ['SCAN_PORTS', 'BRUTE_FORCE', 'LOGIN_REUSSI']
    Retourne : (action_str, confiance_%)
    """
    model = charger_lstm()

    # Convertir texte → indices
    indices = [ACTIONS_INV.get(a, 0) for a in sequence_texte]

    # Encoder en one-hot (padder si < SEQ_LEN)
    X = np.zeros((1, SEQ_LEN, N_ACTIONS))
    for i, idx in enumerate(indices[-SEQ_LEN:]):
        X[0, i, idx] = 1

    probas = model.predict(X, verbose=0)[0]
    action_idx = int(np.argmax(probas))
    confiance  = round(float(probas[action_idx]) * 100, 1)

    return ACTIONS[action_idx], confiance


def predire_par_regles(sequence_texte):
    """
    Fallback par règles si le modèle n'est pas disponible.
    Utilisé aussi pour la démo rapide.
    """
    derniere = sequence_texte[-1] if sequence_texte else ''
    regles = {
        'SCAN_PORTS':           ('BRUTE_FORCE',          78.0),
        'BRUTE_FORCE':          ('LOGIN_REUSSI',          65.0),
        'LOGIN_REUSSI':         ('TELECHARGEMENT_OUTIL',  82.0),
        'TELECHARGEMENT_OUTIL': ('ESCALADE_PRIVILEGES',   91.0),
        'ESCALADE_PRIVILEGES':  ('EXFILTRATION',          88.0),
        'EXFILTRATION':         ('CHIFFREMENT',           94.0),
        'CHIFFREMENT':          ('CHIFFREMENT',           97.0),
        'CONNEXION_NORMALE':    ('CONNEXION_NORMALE',     99.0),
    }
    return regles.get(derniere, ('CONNEXION_NORMALE', 99.0))