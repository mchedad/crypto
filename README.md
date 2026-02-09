# MonECC - Application de chiffrement/déchiffrement ECC

## Auteur
- **Chedad Mehdi**

## Description
Application en ligne de commande permettant de chiffrer et déchiffrer des messages en utilisant la cryptographie sur courbes elliptiques (ECC).

- **Courbe utilisée** : Y² = X³ + 35X + 3 (mod 101)
- **Point générateur** : P(2, 9)

## Installation

### Prérequis
- Python 3.7 ou supérieur

### Installation des dépendances
```bash
pip install cryptography
```

## Utilisation

### Afficher l'aide
```bash
python ECC.py help
```

### Générer une paire de clés
```bash
python ECC.py keygen
```
Cela crée deux fichiers : `monECC.priv` (clé privée) et `monECC.pub` (clé publique).

#### Options
```bash
python ECC.py keygen -f maClé        # Nom personnalisé (maClé.priv et maClé.pub)
python ECC.py keygen -s 500          # Clé aléatoire entre 1 et 500
```

### Chiffrer un message
```bash
python ECC.py crypt monECC.pub "Mon message secret"
```

#### Options
```bash
python ECC.py crypt monECC.pub "" -i message.txt          # Depuis un fichier
python ECC.py crypt monECC.pub "texte" -o chiffré.txt     # Vers un fichier
```

### Déchiffrer un message
```bash
python ECC.py decrypt monECC.priv "R_b64:cipher_b64"
```

#### Options
```bash
python ECC.py decrypt monECC.priv "" -i chiffré.txt       # Depuis un fichier
python ECC.py decrypt monECC.priv "..." -o clair.txt      # Vers un fichier
```

## Fonctionnement

1. **Keygen** : Génère un nombre aléatoire `k` (clé privée) et calcule `Q = k × P` (clé publique) via la méthode Double-and-Add.
2. **Crypt** : Génère un `k` éphémère, calcule le secret partagé `S = k × Qb`, le hache en SHA256, puis chiffre en AES/CBC.
3. **Decrypt** : Recalcule le secret partagé `S = k × R` à partir de la clé privée, le hache en SHA256, puis déchiffre en AES/CBC.

## Format des clés

### Clé privée (`.priv`)
```
---begin monECC private key---
<base64(k)>
---end monECC key---
```

### Clé publique (`.pub`)
```
---begin monECC public key---
<base64(Qx;Qy)>
---end monECC key---
```
