# Atelier 2 : construire des trames réseau avec Scapy

**Sécurité avec Python · Séance 2**

Un poste inconnu s'est branché sur le réseau de Maison Tilvert. Vous allez apprendre à construire des trames, scanner un serveur,
puis dresser la liste des machines présentes. Vous jouerez ensuite le pirate, avant d'écrire le script qui le repère.

📄 Le contexte est dans [`docs/organisation-fictive.md`](docs/organisation-fictive.md) : lisez la **section 5** (1 min).

> ⚠️ **Scanner une machine sans autorisation peut être puni par la loi.** Restez dans le laboratoire : il est isolé d'Internet.
> La seule exception est l'étape D de l'exercice 2 : trois ports d'un service public, une seule fois.

---

## Démarrer

1. Sur la page GitHub de ce dépôt : **Use this template → Create a new repository**. Choisissez votre compte et laissez **Public**.
2. Dans votre dépôt : **Code → Codespaces → Create codespace on main**.
3. Dans le terminal, créez le réseau du laboratoire :

```bash
make labo
```

4. Dans le **canal général de ce Discord**, publiez **l'adresse de votre dépôt** et une capture du résultat de `make labo`.

> **Le Codespace s'est mis en veille ?** Le laboratoire disparaît, pas vos fichiers. Rechargez la page, puis retapez `make labo`.

## Le laboratoire

`make labo` crée ces machines dans votre Codespace. Chacune a sa carte réseau `eth0`.

![Schéma du laboratoire : dans le Codespace, quatre nœuds et une passerelle sont reliés par un commutateur, sans accès à Internet](docs/laboratoire.svg)

Le nœud 4 est en pointillés : il n'existe pas au départ. Vous le brancherez à l'exercice 4, avec `make pirate`.

| Machine | Adresse IP | Rôle | Pour y entrer |
|---|---|---|---|
| Nœud 1 | 10.0.45.4 | Votre poste | `make noeud N=1` |
| Nœud 2 | 10.0.45.5 | Le serveur | |
| Nœud 3 | 10.0.45.6 | Le poste de la comptabilité | |
| Nœud 4 | 10.0.45.7 | Le pirate, absent au départ | `make noeud N=4` |
| Passerelle | 10.0.45.1 | La sortie du réseau | |

**Regardez toujours le début de la ligne du terminal :**

- `[nœud 1]` : vous êtes sur le nœud 1. Tapez `exit` pour en sortir.
- pas de `[nœud …]` : vous êtes dans le Codespace. C'est ici que l'on tape les commandes `make`.

## Comment ça marche

- Chaque exercice a **un fichier** dans `travail/`. Cherchez les mentions `À COMPLÉTER`.
- **Copiez une seule commande à la fois** dans le terminal, et attendez son résultat avant la suivante.
- `make check` montre où vous en êtes. `make check EX=2` explique ce qui reste à corriger dans l'exercice 2.
- **Bloqué ?** `make rattrapage EX=2` charge la solution des exercices 1 à 2 que vous n'avez pas réussis.
- **Un fichier est abîmé ?** `make zero EX=2` le remet dans son état de départ.
- **Le réseau ne répond plus ?** `make labo` le remet à neuf.
- **Astuce :** le bouton **+** du terminal en ouvre un second. Gardez-en un sur le nœud 1 et un dans le Codespace.

## Les exercices

| # | Exercice | Durée | Guidage | Preuve |
|---|---|---|---|---|
| 0 | Démarrer le laboratoire | 10 min | ●●● | Capture Discord n° 1 : `make labo` |
| 1 | Construire une trame | 20 min | ●●● | |
| 2 | Scanner les ports d'un hôte | 35 min | ●●○ | Capture Discord n° 2 : le scan du nœud 2 |
| 3 | Découvrir le réseau | 25 min | ●●○ | |
| 4 | Usurper une adresse MAC | 15 min | ●●● | |
| 5 | Détecter l'usurpation → **livrable n° 2** | 35 min | ●○○ | Capture Discord n° 3 : l'alerte |
| A | Parcours expert : empoisonnement ARP | libre | ○○○ | |

---

### Exercice 1 : construire une trame
**Où travailler :** vous tapez des commandes Scapy sur le nœud 1, et vous notez vos réponses dans `travail/ex1_trame.yaml`.

**Étape 1.** Entrez sur le nœud 1 :

```bash
make noeud N=1
```

**Étape 2.** Lancez Scapy. L'invite devient `>>>` :

```bash
scapy
```

**Étape 3.** Construisez une trame. Le signe `/` empile les couches :

```python
trame = Ether() / IP(dst="10.0.45.5") / ICMP()
```

**Étape 4.** Regardez-la, puis répondez à la **question 1** :

```python
trame.show()
```

**Étape 5.** Envoyez-la et gardez la réponse :

```python
reponse = srp1(trame, iface="eth0")
```

**Étape 6.** Lisez la réponse, puis répondez aux **questions 2, 3 et 4** :

```python
reponse.show()
```

**Étape 7.** Sortez de Scapy :

```python
exit()
```

**Étape 8.** Dans le terminal du Codespace, vérifiez :

```bash
make check EX=1
```

<details><summary>💡 Indices</summary>

- Question 2 : dans la réponse, l'expéditeur (`src`) est le nœud 2, et le destinataire (`dst`) est vous.
- Question 4 : dans `trame.show()`, la ligne `dst` de la couche Ethernet vaut `None`. Scapy a dû demander l'adresse au réseau avant d'envoyer.
</details>

### Exercice 2 : scanner les ports d'un hôte
**Où travailler :** vous complétez `travail/ex2_scanner.py`, puis vous le lancez sur le nœud 1.

**Étape A.** Complétez `construire` : une couche IP vers `cible`, puis une couche TCP vers `port` avec le drapeau `"S"`.

**Étape B.** Complétez `interpreter` : `"ouvert"`, `"fermé"` ou `"filtré"`.

**Étape C.** Lancez le script **sur le nœud 1**, puis notez les ports ouverts dans `OUVERTS_NOEUD2` :

```bash
python3 travail/ex2_scanner.py
```

📸 **Discord :** une capture du scan du nœud 2, dans le canal général de ce Discord.

**Étape D.** Quels ports sont ouverts sur le serveur DNS de Google ? Lancez cette commande **dans le terminal du Codespace**,
car les nœuds n'ont pas Internet. Notez le résultat dans `OUVERTS_GOOGLE` :

```bash
sudo python3 travail/ex2_scanner.py 8.8.8.8 53 80 443
```

**Étape E.** Vérifiez :

```bash
make check EX=2
```

<details><summary>💡 Indices</summary>

- Un paquet IP / UDP vers le port 53 s'écrit `IP(dst="10.0.45.5") / UDP(dport=53)`. Adaptez-le à TCP, et ajoutez `flags="S"`.
- `reponse.haslayer(TCP)` dit si la réponse a une couche TCP. `reponse[TCP].flags == 0x12` compare ses drapeaux.
- Commencez par le cas `reponse is None` : une réponse vide n'a pas de couche à lire.
- `Operation not permitted` : vous avez lancé le script dans le Codespace sans `sudo`.
</details>

### Exercice 3 : découvrir le réseau
**Où travailler :** vous complétez `travail/ex3_decouvrir.py`, puis vous le lancez sur le nœud 1.

**Étape A.** Complétez `construire` : une trame Ethernet vers `ff:ff:ff:ff:ff:ff`, qui transporte une question ARP pour `reseau`.

**Étape B.** Complétez `relever` : ajoutez à la liste le couple (adresse IP, adresse MAC) de chaque réponse.

**Étape C.** Lancez le script **sur le nœud 1**, puis notez le nombre d'adresses dans `NOMBRE_ADRESSES` :

```bash
python3 travail/ex3_decouvrir.py
```

**Étape D.** L'adresse du nœud 1 n'apparaît pas. Expliquez pourquoi dans `POURQUOI_PAS_NOEUD1`.

**Étape E.** Dans le terminal du Codespace, vérifiez :

```bash
make check EX=3
```

<details><summary>💡 Indices</summary>

- `releve.append((a, b))` ajoute un couple : notez les doubles parenthèses.
- `recu.psrc` est l'adresse IP de celui qui répond, `recu.hwsrc` son adresse MAC.
</details>

### Exercice 4 : usurper une adresse MAC
**Où travailler :** vous tapez des commandes sur le nœud 4, et vous notez vos réponses dans `travail/ex4_usurper.yaml`.

Vous êtes maintenant le pirate. Vous allez prendre l'adresse MAC du nœud 3, le poste de la comptabilité.

**Étape 1.** Dans le terminal du Codespace, branchez le nœud 4 :

```bash
make pirate
```

Puis entrez dessus :

```bash
make noeud N=4
```

**Étape 2.** Regardez son adresse MAC, sur la ligne `link/ether`. C'est la **question 1** :

```bash
ip link show eth0
```

**Étape 3.** Arrêtez la carte réseau :

```bash
ip link set dev eth0 down
```

**Étape 4.** Donnez-lui l'adresse MAC du nœud 3 :

```bash
ip link set dev eth0 address 02:42:0a:00:2d:06
```

**Étape 5.** Redémarrez la carte :

```bash
ip link set dev eth0 up
```

**Étape 6.** Regardez de nouveau son adresse MAC. C'est la **question 2** :

```bash
ip link show eth0
```

**Étape 7.** **Sur le nœud 1**, relancez votre découverte du réseau, puis répondez aux **questions 3 et 4** :

```bash
python3 travail/ex3_decouvrir.py
```

**Étape 8.** Dans le terminal du Codespace, vérifiez :

```bash
make check EX=4
```

### Exercice 5 : détecter l'usurpation
**Où travailler :** vous complétez `travail/ex5_detecteur.py`, puis vous le lancez sur le nœud 1.

Votre script de l'exercice 3 affiche le problème, mais ne prévient personne. À vous d'écrire celui qui donne l'alerte.

**Étape A.** Complétez `regrouper` : pour chaque adresse MAC, la liste de ses adresses IP.

**Étape B.** Complétez `suspectes` : gardez seulement les MAC qui portent plusieurs adresses IP.

**Étape C.** Un routeur peut porter plusieurs adresses IP sans être un pirate. Dans `suspectes`, ignorez les MAC présentes dans `autorisees`.

**Étape D.** Lancez le script **sur le nœud 1**, avec le pirate encore en place :

```bash
python3 travail/ex5_detecteur.py
```

📸 **Discord :** une capture où l'on voit la ligne `ALERTE`, dans le canal général de ce Discord.

**Étape E.** Dans le terminal du Codespace, vérifiez :

```bash
make check EX=5
```

**Étape F.** Produisez le livrable, puis regardez `livrables/bilan.md` :

```bash
make livrable
```

<details><summary>💡 Indices</summary>

- `if mac not in ip_par_mac: ip_par_mac[mac] = []` crée la liste la première fois.
- Une machine peut répondre deux fois à la même question. Avant d'ajouter une IP, vérifiez qu'elle n'est pas déjà dans la liste.
- Pour filtrer un dictionnaire : `{nom: notes for nom, notes in classe.items() if len(notes) > 3}`.
- « Aucune MAC en double » alors que l'exercice 4 est fait ? Vous avez relancé `make labo`. Refaites les étapes 1 à 5 de l'exercice 4.
</details>

---

## Pour aller plus loin

### Parcours expert A : empoisonnement ARP
**Où travailler :** vous complétez `travail/exA_empoisonnement.py`, puis vous le lancez dans le terminal du Codespace.

Autre jour, autre attaque. Le pirate garde sa propre MAC, mais répond à la place d'une autre machine : « cette adresse IP, c'est moi ».
La capture est dans `donnees/capture_arp.pcap`. Trouvez l'**adresse IP annoncée par deux MAC**, puis la MAC du pirate.

```bash
python3 travail/exA_empoisonnement.py
```

```bash
make check EX=A
```

<details><summary>💡 Indices</summary>

- C'est l'exercice 5 à l'envers : une IP pour plusieurs MAC.
- `rdpcap(...)` renvoie une liste de paquets. `for p in rdpcap(str(CAPTURE)): print(p.summary())` les affiche un par un.
</details>

---

## Avant de partir

1. Dans le terminal du Codespace, `make check` : les exercices 1 à 5 sont en vert.
2. Envoyez votre travail sur GitHub :

```bash
git add . && git commit -m "Fin de l'atelier" && git push
```

3. Sur GitHub, l'onglet **Actions** affiche une coche verte.
4. Arrêtez votre Codespace sur github.com/codespaces, pour ne pas consommer vos heures gratuites.

---

<details><summary>🧪 Solution de secours : faire l'atelier sur lab-boris.fr</summary>

Si les Codespaces ne marchent pas, utilisez le laboratoire numérique. Les scripts sont les mêmes, seules les adresses changent.

1. Ouvrez [lab-boris.fr](http://lab-boris.fr/) et cliquez trois fois sur **+ ADD NEW INSTANCE**. L'adresse IP de chaque nœud est affichée en haut.
2. Sur le nœud 1, installez Scapy, une commande à la fois :

```bash
git clone --depth 1 https://github.com/secdev/scapy.git ~/scapy
```

3. Toujours sur le nœud 1, récupérez votre dépôt (remplacez l'adresse par la vôtre), puis entrez dans son dossier avec `cd` :

```bash
git clone https://github.com/VOTRE-COMPTE/VOTRE-DEPOT.git
```

4. Indiquez à Python où est Scapy. À refaire dans chaque nouveau terminal :

```bash
export PYTHONPATH=~/scapy
```

5. Remplacez les adresses du laboratoire par les vôtres : `CIBLE` dans l'exercice 2, `RESEAU` dans l'exercice 3, `ip_noeud2` dans l'exercice 1.
6. Exercice 1 : au lieu de `scapy`, lancez `~/scapy/run_scapy`. Exercice 4 : au lieu de `make pirate`, ajoutez une quatrième instance.

`make check` ne tourne pas sur ce laboratoire. Complétez les fichiers sur le site de GitHub, récupérez-les sur le nœud 1 avec `git pull`,
et lisez le résultat dans l'onglet **Actions**. Les ports ouverts et le nombre de machines peuvent être différents. Pour coller dans le terminal : **Ctrl+Maj+V** dans Chrome,
**Maj+Inser** dans Firefox.
</details>

<details><summary>💻 Je n'ai que mon VS Code</summary>

`make labo` a besoin de Linux. Avec Docker Desktop et l'extension **Dev Containers**, ouvrez le dossier puis choisissez
**Reopen in Container**. Sinon, ouvrez un Codespace.
</details>
