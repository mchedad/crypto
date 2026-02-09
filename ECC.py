#!/usr/bin/env python3
"""
MonECC - Application de chiffrement/déchiffrement ECC en ligne de commande.

Courbe utilisée : Y² = X³ + 35X + 3 (mod 101)
Point de base P  : (2, 9)

Auteur : Chedadi
"""

import sys
import os
import random
import base64
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding


# ============================================================================
# Paramètres de la courbe elliptique
# ============================================================================
A = 35          # Coefficient a de la courbe
B = 3           # Coefficient b de la courbe
P_MOD = 101     # Modulo (nombre premier)
G = (2, 9)      # Point générateur (base point)


# ============================================================================
# Arithmétique sur la courbe elliptique (codée à la main)
# ============================================================================

def mod_inverse(a, p):
    """Calcule l'inverse modulaire de a modulo p en utilisant l'algorithme étendu d'Euclide."""
    if a == 0:
        raise ValueError("Pas d'inverse modulaire pour 0")
    g, x, _ = extended_gcd(a % p, p)
    if g != 1:
        raise ValueError(f"Pas d'inverse modulaire pour {a} mod {p}")
    return x % p


def extended_gcd(a, b):
    """Algorithme d'Euclide étendu. Retourne (gcd, x, y) tel que a*x + b*y = gcd."""
    if a == 0:
        return b, 0, 1
    g, x, y = extended_gcd(b % a, a)
    return g, y - (b // a) * x, x


def point_add(p1, p2):
    """
    Addition de deux points sur la courbe elliptique.
    Retourne le point résultant.
    None représente le point à l'infini (élément neutre).
    """
    # Cas du point à l'infini
    if p1 is None:
        return p2
    if p2 is None:
        return p1

    x1, y1 = p1
    x2, y2 = p2

    # Si les points ont la même abscisse
    if x1 == x2:
        # Points opposés => point à l'infini
        if (y1 + y2) % P_MOD == 0:
            return None
        # Points identiques => doublement
        return point_double(p1)

    # Calcul de la pente (lambda)
    lam = ((y2 - y1) * mod_inverse(x2 - x1, P_MOD)) % P_MOD

    # Calcul du nouveau point
    x3 = (lam * lam - x1 - x2) % P_MOD
    y3 = (lam * (x1 - x3) - y1) % P_MOD

    return (x3, y3)


def point_double(p1):
    """
    Doublement d'un point sur la courbe elliptique.
    Retourne le point résultant.
    """
    if p1 is None:
        return None

    x1, y1 = p1

    if y1 == 0:
        return None

    # Calcul de la pente (lambda) pour le doublement
    lam = ((3 * x1 * x1 + A) * mod_inverse(2 * y1, P_MOD)) % P_MOD

    # Calcul du nouveau point
    x3 = (lam * lam - 2 * x1) % P_MOD
    y3 = (lam * (x1 - x3) - y1) % P_MOD

    return (x3, y3)


def scalar_multiply(k, point):
    """
    Multiplication scalaire d'un point par k en utilisant la méthode Double-and-Add.
    Calcule k * point de manière efficace.
    """
    if k == 0 or point is None:
        return None

    if k < 0:
        # Pour les k négatifs, on inverse le point et on utilise |k|
        k = -k
        point = (point[0], (-point[1]) % P_MOD)

    result = None    # Point à l'infini (élément neutre)
    addend = point

    while k > 0:
        if k & 1:  # Si le bit de poids faible est 1
            result = point_add(result, addend)
        addend = point_double(addend)
        k >>= 1

    return result


def is_on_curve(point):
    """Vérifie qu'un point est sur la courbe Y² = X³ + 35X + 3 (mod 101)."""
    if point is None:
        return True
    x, y = point
    return (y * y) % P_MOD == (x * x * x + A * x + B) % P_MOD


# ============================================================================
# Gestion des clés
# ============================================================================

def generate_keys(k_max=1000, filename="monECC"):
    """
    Génère une paire de clés ECC.
    - Clé privée : k (nombre aléatoire entre 1 et k_max)
    - Clé publique : Q = k * G
    Écrit les fichiers .priv et .pub.
    """
    # Retry until we get a valid Q (not point at infinity)
    for _ in range(100):
        k = random.randint(1, k_max)
        Q = scalar_multiply(k, G)
        if Q is not None and is_on_curve(Q):
            break
    else:
        print("Erreur : Impossible de générer une clé valide après 100 tentatives.")
        sys.exit(1)

    # Écriture de la clé privée
    priv_file = f"{filename}.priv"
    k_b64 = base64.b64encode(str(k).encode('utf-8')).decode('utf-8')
    with open(priv_file, 'w') as f:
        f.write("---begin monECC private key---\n")
        f.write(f"{k_b64}\n")
        f.write("---end monECC key---\n")

    # Écriture de la clé publique
    pub_file = f"{filename}.pub"
    q_str = f"{Q[0]};{Q[1]}"
    q_b64 = base64.b64encode(q_str.encode('utf-8')).decode('utf-8')
    with open(pub_file, 'w') as f:
        f.write("---begin monECC public key---\n")
        f.write(f"{q_b64}\n")
        f.write("---end monECC key---\n")

    print(f"Clés générées avec succès !")
    print(f"  Clé privée : {priv_file}")
    print(f"  Clé publique : {pub_file}")
    print(f"  k = {k}")
    print(f"  Q = {Q}")


def read_public_key(filepath):
    """Lit une clé publique depuis un fichier .pub et retourne le point Q (Qx, Qy)."""
    if not os.path.exists(filepath):
        print(f"Erreur : Le fichier '{filepath}' n'existe pas.")
        sys.exit(1)

    with open(filepath, 'r') as f:
        lines = f.readlines()

    if len(lines) < 3:
        print("Erreur : Format de fichier de clé publique invalide.")
        sys.exit(1)

    header = lines[0].strip()
    if header != "---begin monECC public key---":
        print(f"Erreur : En-tête invalide. Attendu '---begin monECC public key---', trouvé '{header}'")
        sys.exit(1)

    try:
        decoded = base64.b64decode(lines[1].strip()).decode('utf-8')
        parts = decoded.split(';')
        qx = int(parts[0])
        qy = int(parts[1])
    except Exception as e:
        print(f"Erreur lors de la lecture de la clé publique : {e}")
        sys.exit(1)

    point = (qx, qy)
    if not is_on_curve(point):
        print(f"Erreur : Le point Q={point} n'est pas sur la courbe !")
        sys.exit(1)

    return point


def read_private_key(filepath):
    """Lit une clé privée depuis un fichier .priv et retourne k."""
    if not os.path.exists(filepath):
        print(f"Erreur : Le fichier '{filepath}' n'existe pas.")
        sys.exit(1)

    with open(filepath, 'r') as f:
        lines = f.readlines()

    if len(lines) < 3:
        print("Erreur : Format de fichier de clé privée invalide.")
        sys.exit(1)

    header = lines[0].strip()
    if header != "---begin monECC private key---":
        print(f"Erreur : En-tête invalide. Attendu '---begin monECC private key---', trouvé '{header}'")
        sys.exit(1)

    try:
        k = int(base64.b64decode(lines[1].strip()).decode('utf-8'))
    except Exception as e:
        print(f"Erreur lors de la lecture de la clé privée : {e}")
        sys.exit(1)

    return k


# ============================================================================
# Chiffrement / Déchiffrement
# ============================================================================

def compute_shared_secret(k, Q):
    """
    Calcule le secret partagé S = k * Q.
    Retourne la clé AES dérivée via SHA256.
    """
    S = scalar_multiply(k, Q)

    if S is None:
        print("Erreur : Le secret partagé est le point à l'infini.")
        sys.exit(1)

    # Hachage du secret partagé avec SHA256
    # Conformément à l'exemple du TP : on hache Sx puis Sy séparément
    # Le dernier hash (Sy) est utilisé comme secret AES
    secret_partage = hashlib.sha256(str(S[0]).encode('utf-8'))
    secret_partage = hashlib.sha256(str(S[1]).encode('utf-8'))
    secret_hex = secret_partage.hexdigest()

    return secret_hex


def encrypt_message(message, secret_hex):
    """
    Chiffre un message en AES/CBC avec le secret hashé.
    - IV  : 16 premiers caractères du hash
    - Clé : 16 derniers caractères du hash
    """
    iv = secret_hex[:16].encode('utf-8')
    key = secret_hex[-16:].encode('utf-8')

    # Padding PKCS7
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(message.encode('utf-8'))
    padded_data += padder.finalize()

    # Chiffrement AES/CBC
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    # Retourner en base64 pour l'affichage
    return base64.b64encode(ciphertext).decode('utf-8')


def decrypt_message(ciphertext_b64, secret_hex):
    """
    Déchiffre un message chiffré en AES/CBC avec le secret hashé.
    - IV  : 16 premiers caractères du hash
    - Clé : 16 derniers caractères du hash
    """
    iv = secret_hex[:16].encode('utf-8')
    key = secret_hex[-16:].encode('utf-8')

    try:
        ciphertext = base64.b64decode(ciphertext_b64)
    except Exception as e:
        print(f"Erreur : Le texte chiffré n'est pas un base64 valide : {e}")
        sys.exit(1)

    # Déchiffrement AES/CBC
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()

    # Retrait du padding PKCS7
    unpadder = padding.PKCS7(128).unpadder()
    try:
        data = unpadder.update(padded_data) + unpadder.finalize()
    except Exception as e:
        print(f"Erreur lors du déchiffrement (mauvaise clé ?) : {e}")
        sys.exit(1)

    return data.decode('utf-8')


# ============================================================================
# Commandes principales
# ============================================================================

def cmd_keygen(args):
    """Commande keygen : génère une paire de clés."""
    filename = "monECC"
    k_max = 1000

    # Traitement des switchs
    i = 0
    while i < len(args):
        if args[i] == "-f" and i + 1 < len(args):
            filename = args[i + 1]
            i += 2
        elif args[i] == "-s" and i + 1 < len(args):
            try:
                k_max = int(args[i + 1])
                if k_max < 1:
                    print("Erreur : La taille doit être >= 1")
                    sys.exit(1)
            except ValueError:
                print(f"Erreur : '{args[i + 1]}' n'est pas un nombre valide pour -s")
                sys.exit(1)
            i += 2
        else:
            print(f"Erreur : Switch inconnu '{args[i]}'")
            sys.exit(1)

    generate_keys(k_max=k_max, filename=filename)


def cmd_crypt(args):
    """Commande crypt : chiffre un message avec une clé publique."""
    if len(args) < 1:
        print("Erreur : La commande 'crypt' nécessite au moins une clé publique.")
        print("Syntaxe : monECC crypt <fichier_clé_publique> <texte> [switchs]")
        sys.exit(1)

    # Parser les switchs et les arguments positionnels
    positional = []
    output_file = None
    input_file = None
    i = 0
    while i < len(args):
        if args[i] == "-i" and i + 1 < len(args):
            input_file = args[i + 1]
            i += 2
        elif args[i] == "-o" and i + 1 < len(args):
            output_file = args[i + 1]
            i += 2
        else:
            positional.append(args[i])
            i += 1

    if len(positional) < 1:
        print("Erreur : La commande 'crypt' nécessite une clé publique.")
        sys.exit(1)

    key_file = positional[0]
    message = positional[1] if len(positional) > 1 else ""

    # Si -i est fourni, lire le message depuis un fichier
    if input_file:
        if not os.path.exists(input_file):
            print(f"Erreur : Le fichier '{input_file}' n'existe pas.")
            sys.exit(1)
        with open(input_file, 'r', encoding='utf-8') as f:
            message = f.read()

    if not message:
        print("Erreur : Aucun texte à chiffrer. Fournissez un texte ou utilisez -i <fichier>.")
        sys.exit(1)

    # Lire la clé publique
    Q = read_public_key(key_file)

    # Générer un k éphémère pour le chiffrement (retry si secret partagé = infini)
    for _ in range(100):
        k_ephemeral = random.randint(1, 1000)
        R = scalar_multiply(k_ephemeral, G)  # Point éphémère à transmettre
        S = scalar_multiply(k_ephemeral, Q)
        if R is not None and S is not None:
            break
    else:
        print("Erreur : Impossible de calculer un secret partagé valide.")
        sys.exit(1)

    # Calculer le secret partagé S = k_ephemeral * Q
    secret_hex = compute_shared_secret(k_ephemeral, Q)

    # Chiffrer le message
    ciphertext = encrypt_message(message, secret_hex)

    # Format de sortie : R_base64:ciphertext_base64
    r_str = f"{R[0]};{R[1]}"
    r_b64 = base64.b64encode(r_str.encode('utf-8')).decode('utf-8')
    result = f"{r_b64}:{ciphertext}"

    if output_file:
        with open(output_file, 'w') as f:
            f.write(result)
        print(f"Message chiffré écrit dans '{output_file}'")
    else:
        print(f"Message chiffré :")
        print(result)


def cmd_decrypt(args):
    """Commande decrypt : déchiffre un message avec une clé privée."""
    if len(args) < 1:
        print("Erreur : La commande 'decrypt' nécessite au moins une clé privée.")
        print("Syntaxe : monECC decrypt <fichier_clé_privée> <texte_chiffré> [switchs]")
        sys.exit(1)

    # Parser les switchs et les arguments positionnels
    positional = []
    output_file = None
    input_file = None
    i = 0
    while i < len(args):
        if args[i] == "-i" and i + 1 < len(args):
            input_file = args[i + 1]
            i += 2
        elif args[i] == "-o" and i + 1 < len(args):
            output_file = args[i + 1]
            i += 2
        else:
            positional.append(args[i])
            i += 1

    if len(positional) < 1:
        print("Erreur : La commande 'decrypt' nécessite une clé privée.")
        sys.exit(1)

    key_file = positional[0]
    ciphertext_full = positional[1] if len(positional) > 1 else ""

    # Si -i est fourni, lire le texte chiffré depuis un fichier
    if input_file:
        if not os.path.exists(input_file):
            print(f"Erreur : Le fichier '{input_file}' n'existe pas.")
            sys.exit(1)
        with open(input_file, 'r', encoding='utf-8') as f:
            ciphertext_full = f.read().strip()

    if not ciphertext_full:
        print("Erreur : Aucun texte à déchiffrer. Fournissez un texte ou utilisez -i <fichier>.")
        sys.exit(1)

    # Lire la clé privée
    k = read_private_key(key_file)

    # Parser le format R_base64:ciphertext_base64
    if ':' not in ciphertext_full:
        print("Erreur : Format du texte chiffré invalide. Attendu 'R_base64:ciphertext_base64'")
        sys.exit(1)

    parts = ciphertext_full.split(':', 1)
    r_b64 = parts[0]
    ciphertext_b64 = parts[1]

    # Décoder le point R
    try:
        r_decoded = base64.b64decode(r_b64).decode('utf-8')
        r_parts = r_decoded.split(';')
        R = (int(r_parts[0]), int(r_parts[1]))
    except Exception as e:
        print(f"Erreur lors de la lecture du point R : {e}")
        sys.exit(1)

    if not is_on_curve(R):
        print(f"Erreur : Le point R={R} n'est pas sur la courbe !")
        sys.exit(1)

    # Calculer le secret partagé S = k * R
    secret_hex = compute_shared_secret(k, R)

    # Déchiffrer le message
    plaintext = decrypt_message(ciphertext_b64, secret_hex)

    if output_file:
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(plaintext)
        print(f"Message déchiffré écrit dans '{output_file}'")
    else:
        print(f"Message déchiffré :")
        print(plaintext)


def show_help():
    """Affiche le manuel d'utilisation."""
    help_text = """
Script monECC par Chedadi

Syntaxe :
  ECC.py <commande> [<clé>] [<texte>] [switchs]

Commande :
  keygen  : Génère une paire de clés (publique et privée)
  crypt   : Chiffre <texte> pour la clé publique <clé>
  decrypt : Déchiffre <texte> avec la clé privée <clé>
  help    : Affiche ce manuel

Clé :
  Un fichier qui contient une clé publique ("crypt") ou une clé
  privée ("decrypt")

Texte :
  Une phrase en clair ("crypt") ou une phrase chiffrée ("decrypt")

Switchs :
  -f <file>   Précise le nom des clés générées (monECC par défaut)
  -s <size>   Précise la plage d'aléa de la clé (1 à <size>, 1000 par défaut)
  -i <file>   Utilise un fichier texte comme entrée au lieu d'une chaîne
  -o <file>   Écrit le résultat dans un fichier au lieu de l'afficher

Courbe utilisée : Y² = X³ + 35X + 3 (mod 101)
Point générateur : P(2, 9)

Exemples :
  python ECC.py keygen
  python ECC.py keygen -f maClé -s 500
  python ECC.py crypt monECC.pub "Hello World"
  python ECC.py decrypt monECC.priv "R_b64:cipher_b64"
  python ECC.py crypt monECC.pub "" -i message.txt -o chiffré.txt
  python ECC.py decrypt monECC.priv "" -i chiffré.txt -o clair.txt
"""
    print(help_text)


# ============================================================================
# Point d'entrée principal
# ============================================================================

def main():
    if len(sys.argv) < 2 or sys.argv[1].lower() == "help":
        show_help()
        sys.exit(0)

    command = sys.argv[1].lower()
    remaining_args = sys.argv[2:]

    if command in ("keygen",):
        cmd_keygen(remaining_args)
    elif command in ("crypt", "crytp"):
        cmd_crypt(remaining_args)
    elif command in ("decrypt", "decrytp"):
        cmd_decrypt(remaining_args)
    else:
        print(f"Erreur : Commande inconnue '{command}'")
        print("Utilisez 'help' pour afficher le manuel.")
        sys.exit(1)


if __name__ == "__main__":
    main()
