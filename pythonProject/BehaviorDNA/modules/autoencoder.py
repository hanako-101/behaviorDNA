import numpy as np
import os
from tensorflow import keras
from tensorflow.keras import layers


def construire_autoencoder(input_dim):
    """
    Construit un autoencoder qui compresse input_dim → 64D (embedding)
    Plus léger que 128D pour un PC sans GPU
    """
    # --- ENCODEUR ---
    input_layer = keras.Input(shape=(input_dim,))
    x = layers.Dense(128, activation='relu')(input_layer)
    x = layers.BatchNormalization()(x)
    x = layers.Dropout(0.2)(x)
    x = layers.Dense(64, activation='relu')(x)   # ← vecteur 64D (embedding)

    # --- DECODEUR ---
    x2 = layers.Dense(128, activation='relu')(x)
    x2 = layers.BatchNormalization()(x2)
    output_layer = layers.Dense(input_dim, activation='sigmoid')(x2)

    autoencoder = keras.Model(input_layer, output_layer, name='autoencoder')
    encodeur    = keras.Model(input_layer, x, name='encodeur')

    autoencoder.compile(optimizer='adam', loss='mse')
    print(f"Autoencoder construit | input={input_dim}D → embedding=64D")
    return autoencoder, encodeur


def entrainer_autoencoder(X, epochs=20):
    """
    Entraîne l'autoencoder et sauvegarde les modèles.
    Retourne l'encodeur entraîné.
    """
    autoencoder, encodeur = construire_autoencoder(X.shape[1])

    # Callback pour arrêter si plus d'amélioration
    early_stop = keras.callbacks.EarlyStopping(
        monitor='val_loss', patience=3, restore_best_weights=True
    )

    autoencoder.fit(
        X, X,
        epochs=epochs,
        batch_size=256,
        shuffle=True,
        validation_split=0.1,
        callbacks=[early_stop],
        verbose=1
    )

    os.makedirs('models', exist_ok=True)
    autoencoder.save('models/autoencoder.keras')  # format moderne (pas .h5)
    encodeur.save('models/encodeur.keras')
    print("Modèles sauvegardés : models/autoencoder.keras | models/encodeur.keras")
    return encodeur


def obtenir_embeddings(encodeur, X):
    """Transforme X en vecteurs 64D"""
    embeddings = encodeur.predict(X, verbose=0)
    print(f"Embeddings générés : {embeddings.shape}")
    return embeddings


def charger_encodeur():
    """Charge l'encodeur sauvegardé"""
    chemin = 'models/encodeur.keras'
    if not os.path.exists(chemin):
        raise FileNotFoundError(
            "Encodeur introuvable. Lance d'abord entrainer_autoencoder()."
        )
    return keras.models.load_model(chemin)


def charger_encodeur_ou_entrainer(X=None):
    """Charge l'encodeur si existe, sinon entraîne automatiquement"""
    chemin = 'models/encodeur.keras'
    if os.path.exists(chemin):
        print("✓ Encodeur chargé depuis models/")
        return keras.models.load_model(chemin)
    elif X is not None:
        print("Encodeur absent — entraînement automatique...")
        return entrainer_autoencoder(X)
    else:
        raise FileNotFoundError("Lance d'abord train.py pour entraîner les modèles")


def calculer_score_anomalie(autoencoder, X):
    """
    Calcule le score de menace réel basé sur l'erreur de reconstruction.
    Plus l'erreur est grande = plus c'est anormal = plus c'est dangereux.
    """
    X_reconstruit = autoencoder.predict(X, verbose=0)
    erreurs = np.mean(np.power(X - X_reconstruit, 2), axis=1)
    # Normaliser entre 0 et 100
    score = float(np.mean(erreurs))
    score_normalise = min(int(score * 1000), 100)
    return score_normalise