# Saperlipopette

Permet de parser une table USR02 exportée via SE16, SE16N ou SE17.

⚠️ Seul le mode d'export "FICHIER NON CONVERTI" est pris en charge (faut pas abuser non plus)

Soit via l'export proposé directement par la transaction, soit via Système > Liste > Sauvegarder > Fichier local (non converti)

Features :
- Génération de fichier de hash pour hashcat ou john
- Analyse d'un potfile pour associer les mots de passe cassés aux comptes dans USR02
- Export des mots de passes cassés BCODE, PASSCODE ou I-SSHA pour les réutiliser comme wordlist
- Analyse les autorisations à partir des exports SUIM
- Génération d'un rapport détaillé sur chaque utilisateur, statut du compte, mot de passe cassé ou non, etc.

![](./output.png)

## Prérequis
- openpyxl==3.1.5
- pandas==3.0.0

## Installation
```sh
git clone https://git.xmco.fr/jcouppey/saperlipopette.git
cd saperlipopette
pip install -r requirements.txt
```

## Help
```
usage: saperlipopette.py [-h] --sid SID [--mandant MANDANT] --usr02-file USR02_FILE --mode MODE [--suim_file SUIM_FILE] [--hashcat-output] [--john-output] [--potfile POTFILE] [--pwned-only] [--active-only]
                         [--dialog-only] [--hide-pwd] [--export-hash-wordlist] [--export-output]

options:
  -h, --help            show this help message and exit
  --sid SID             SID
  --mandant MANDANT     Mandant (000-999) required except with se17 import mode
  --usr02-file USR02_FILE
                        USR02 file exported via SE16,SE17,CSV (unconverted format)
  --mode MODE           USR02 export mode [SE16, SE17 (unconverted format), CSV (separator ;)]
  --suim_file SUIM_FILE
                        Give suim file[s] (unconverted format)
  --hashcat-output      Export hash output for hashcat: <SID>-USR02-HASHCAT.<TYPE>
  --john-output         Export hash output for john the ripper: <SID>-USR02-JOHN.<TYPE>
  --potfile POTFILE     Give potfile to identify compromised users
  --pwned-only          Show compromised users only
  --active-only         Show only active users (not expired or locked)
  --dialog-only         Show Dialog users only
  --hide-pwd            Hide passwords
  --export-hash-wordlist
                        Export hash wordlist
  --export-output       Export data to an excel file
```


## Utilisation
```bash
# Analyse simple d'un dump USR02 exporté avec SE16
# ⚠️ Mandant requis au format SE16
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mandant 310 --mode se16

# Analyse simple d'un dump USR02 exporté avec SE17
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE17-USR02.txt --mode se17

# Export avec formatage Hashcat et John
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mode se16 --mandant 310 --hashcat-output --john-output

# Analyse en utilisant un potfile
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mode se16 --mandant 310 --potfile [POTFILE]

# Générer une wordlist par type de hash pour les réutiliser dans John et Hashcat
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mode se16 --mandant 310 --potfile [POTFILE] --export-hash-wordlist

# Afficher uniquement les utilisateurs compromis
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mode se16 --mandant 310 --potfile [POTFILE] --pwned-only

# Afficher uniquement les utilisateurs actifs compromis de type Dialog
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mode se16 --mandant 310 --potfile [POTFILE] --pwned-only --active-only --dialog-only

# Afficher uniquement les utilisateurs actifs (non bloqués et non expirés)
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mode se16 --mandant 310 --active-only

# Afficher uniquement les utilisateurs type Dialog
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mode se16 --mandant 310 --dialog-only

# Afficher les utilisateurs en cachant les mots de passes
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mode se16 --mandant 310 --hide-pwd

# Extraire les utilisateurs autorisés à exécuter une transaction via un export SUIM
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mode se16 --mandant 310 --potfile [POTFILE] --suim [SUIM_FILE_1] --suim [SUIM_FILE_2] --suim [SUIM_FILE_3]

# Générer un rapport excel complet
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mode se16 --mandant 310 --potfile [POTFILE] --suim [SUIM_FILE_1] --suim [SUIM_FILE_2] --suim [SUIM_FILE_3] --export-output
```

## Rapport EXCEL
- Crée un fichier USR02-export.xlsx
- Crée une feuille {SID}-USR02
- Si on a plusieurs environnements ça crée une nouvelle feuille sans écraser le fichier excel.

## Colonnes USR02 - valeurs possibles
### Mdp est initial
- 0 : indéterminé
- 1 : vrai 
- 2 : faux

ENV BCODE	PASSCODE	X-ISSHA 1024	X-ISSHA 15000	TOTAL
ABC	477	472	751	0	769
DEF	100	127	24855	0	24985
GHI	75	75	186	138	326
JKL	0	0	182	0	182
MNO	0	0	594	0	594
PQR	504	504	325	0	829
STU	35	31	1415	0	1438

### Statut blocage
- 0   : non bloqué
- 32  : bloqué par l'admin central de l'ACU 
- 64  : bloqué par l'admin 
- 128 : bloqué apres connexion erronée
- Si plusieurs blocages, la zone contient la somme des valeurs

### Statut du mot de passe
- 254 : Le mdp ne peut pas être modifié,
- 255 : Impossible de modifier le mdp,
- 0   : Le mdp peut être modifié,
- 1   : Le mdp est initial et doit être modiifé,
- 2   : Le mdp est expiré et doit être modifié,
- 3   : Mdp doit être modifié en raison de règles plus strictes

## TODO
- Prendre en charge un export USR02 généré directement via hdbsql sur un serveur
- Ajouter des exports d'exemples (ceux de RM ?)
- Préciser le type d'export à utiliser pour SUIM
- Sort -u le fichier de wordlist de hash
- Sortir un export username:password global ?
- Mettre le format BCODE et PASSCODE en texte et pas en numérique
- Gérer le mandant via USR02 ou via l'argument
- Mettre le hash qu'il faut casser pour avoir le mdp
- Dire peut etre le nb de comptes qui ont un mdp final BCODE / PASSCODE ?

## Cas spéciaux
### Exemples d'interprétation
Sans aucun filtre, si les stats affichent : 
- 37 users with cracked passwords out of 24985
  - 33 BCODE cracked out of 100
  - 32 PASSCODE cracked out of 127
  - 5 X-ISSHA cracked out of 24855

Mais qu'avec --pwned-only, ça affiche : 
- 37 users with cracked passwords out of 37
  - 29 BCODE cracked out of 100
  - 32 PASSCODE cracked out of 127
  - 5 X-ISSHA cracked out of 24855

Cela signifie qu'il y a 4 BCODES supplémentaires qui ont été cassés sur les 24 985 mais qui ne correspondent pas au mot de passe réel de l'utilisateur car son PASSCODE ou son x-iSSHA n'ont pas été cassés.

### Cas où le compte ne fonctionne pas mais n'est ni expiré, ni bloqué
TODO (hint: passwd policy)

