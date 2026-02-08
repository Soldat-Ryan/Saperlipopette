# Saperlipopette

Permet de parser une table USR02 exportée via SE16, SE16N ou SE17.</br>
⚠️ Seul le mode d'export "FICHIER NON CONVERTI" est pris en charge (faut pas abuser non plus)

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
usage: saperlipopette.py [-h] --sid SID [--mandant MANDANT] --usr02-file USR02_FILE [--se17] [--suim_file SUIM_FILE] [--hashcat-output] [--john-output] [--potfile POTFILE] [--pwned-only] [--active-only]
                         [--dialog-only] [--hide-pwd] [--export-hash-wordlist] [--export-output]

optional arguments:
  -h, --help            show this help message and exit
  --sid SID             SID
  --mandant MANDANT     Mandant (000-999) required except with se17 import mode
  --usr02-file USR02_FILE
                        USR02 file exported via SE16,SE16N (unconverted format)
  --se17                USR02 Table exported via SE17 (unconverted format)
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
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mandant 310

# Analyse simple d'un dump USR02 exporté avec SE17
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE17-USR02.txt --se17

# Export avec formatage Hashcat et John
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mandant 310 --hashcat-output --john-output

# Analyse en utilisant un potfile
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mandant 310 --potfile [POTFILE]

# Générer une wordlist par type de hash pour les réutiliser dans John et Hashcat
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mandant 310 --potfile [POTFILE] --export-hash-wordlist

# Afficher uniquement les utilisateurs compromis
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mandant 310 --potfile [POTFILE] --pwned-only

# Afficher uniquement les utilisateurs actifs compromis de type Dialog
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mandant 310 --potfile [POTFILE] --pwned-only --active-only --dialog-only

# Afficher uniquement les utilisateurs actifs (non bloqués et non expirés)
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mandant 310 --active-only

# Afficher uniquement les utilisateurs type Dialog
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mandant 310 --dialog-only

# Afficher les utilisateurs en cachant les mots de passes
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mandant 310 --hide-pwd

# Extraire les utilisateurs autorisés à exécuter une transaction via un export SUIM
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mandant 310 --potfile [POTFILE] --suim [SUIM_FILE_1] --suim [SUIM_FILE_2] --suim [SUIM_FILE_3]

# Générer un rapport excel complet
python3 saperlipopette-v3.py --sid [SID] --usr02-file SE16-USR02.txt --mandant 310 --potfile [POTFILE] --suim [SUIM_FILE_1] --suim [SUIM_FILE_2] --suim [SUIM_FILE_3] --export-output
```


