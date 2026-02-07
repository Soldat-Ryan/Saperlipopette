#/usr/bin/env python3

import os
import re
import sys
import attrs
import argparse
from datetime import datetime
#import pandas as pd

SEP=b"|"
METADATA=b"-----"
DEFAULT_BCODE = "0000000000000000"
DEFAULT_PASSCODE = "0000000000000000000000000000000000000000"
DEFAULT_ISSHA = ""
DEFAULT_DATE = "00.00.0000"
SID = ""


class bcolors:
    BLACK = '\033[30m'
    RED = '\033[31m'
    GREEN = '\033[32m'
    ORANGE = '\033[33m'
    BLUE = '\033[34m'
    PURPLE = '\033[35m'
    CYAN = '\033[36m'
    LIGHTGREY = '\033[37m'
    DARKGREY = '\033[90m'
    LIGHTRED = '\033[91m'
    LIGHTGREEN = '\033[92m'
    YELLOW = '\033[93m'
    LIGHTBLUE = '\033[94m'
    ROSE = '\033[95m'
    LIGHTCYAN = '\033[96m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    # print(bcolors.RED)
    # print(bcolors.ENDC)


def log(MSG):
    sys.stderr.write(f"{bcolors.LIGHTRED}[!] {MSG}{bcolors.ENDC}\n")


class USR02_manager:
    def __init__(self):
        self.entries = []
        self.bname_index = {}
        self.type_index = {}
        self.iSSHA_index = {}

    def add_entry(self, usr02_obj):
        """Ajoute un objet USR02 et met à jour tous les index"""
        index = len(self.entries)
        self.entries.append(usr02_obj)
        
        # Index par BNAME
        if usr02_obj.bname:
            self.bname_index[usr02_obj.bname] = index        

        # Index par TYPE
        if usr02_obj.type:
            if usr02_obj.type not in self.type_index:
                self.type_index[usr02_obj.type] = []
            self.type_index[usr02_obj.type] = index

        # Index par X-ISSHA
        if usr02_obj.iSSHA:
            if usr02_obj.iSSHA not in self.iSSHA_index:
                self.iSSHA_index[usr02_obj.iSSHA] = []
            self.iSSHA_index[usr02_obj.iSSHA] = index

        return index

    def find_index_by_bname(self, bname):
        """Trouve l'index par BNAME - O(1)"""
        return self.bname_index.get(bname, -1)

    def get_user_by_bname(self, bname):
        """Récupère directement l'objet USR02 par BNAME"""
        index = self.find_index_by_bname(bname)
        return self.entries[index] if index != -1 else None

    def find_index_by_issha(self, issha):
        """Trouve l'index par ISSHA - O(1)"""
        return self.iSSHA_index.get(issha, -1)

    def get_user_by_issha(self, issha):
        """Récupère directement l'objet USR02 par ISSHA"""
        index = self.find_index_by_issha(issha)
        return self.entries[index] if index != -1 else None

    def get_users_by_type(self, user_type):
        """Récupère tous les utilisateurs d'un certain TYPE"""
        index = self.type_index.get(user_type, [])
        return [self.entries[i] for i in index]

    def count(self):
        """Nombre total d'entrées"""
        return len(self.entries)

    def print_all(self, active=False, dialog=False, hide_pwd=False):
        """Affiche tout """
        header = f"| --- | {'-----------------':18} | {'----------':10} | {'-------------':13} | {'----------------':<18} | {'-------------------':<20} | {'--------':9} | {'----------':10} | {'--------------':10} | {'-----------------------------------------':40}"
        count = 0
        print()
        print(f"| {'SID':3} | {'BNAME':18} | {'MANDANT':10} | {'TYPE':13} | {'PASSWORD':<18} | {'CRACKED HASH TYPE':<20} | {'LOCKED':9} | {'EXPIRED':10} | {'LOGIN ATTEMPTS':10} | {'TCODE':40}")
        print(header)
        for entry in self.entries:
            if hide_pwd:
                entry.hide = True

            # TO FIX LATER
            #   
            if active:
                if ("ACTIVE" in entry.expired ) and ("UNLOCKED" in entry.locked):
                    if dialog:
                        if ("Dialog" in entry.type):
                            entry.print_cracked_pwd()
                    else:
                        entry.print_cracked_pwd()
            else:
                if dialog:
                    if ("Dialog" in entry.type):
                        entry.print_cracked_pwd()
                    else:
                        entry.print_cracked_pwd()
                else:
                    entry.print_cracked_pwd()
        print(header)
        print()


    def export_hash_format(self, cracking_tool):
        """Generate hash files for hashcat and/or john
        """
        os.makedirs(SID, exist_ok=True)
        # HASHCAT MODE
        if cracking_tool == "HASHCAT":
            with open(f"{SID}/{SID}-USR02-{cracking_tool}.bcode", "w") as fd:
                for entry in self.entries:
                    if entry.bcode != DEFAULT_BCODE:
                        fd.write(f"{entry.bname}:{entry.bname}${entry.bcode}\n")
            with open(f"{SID}/{SID}-USR02-{cracking_tool}.passcode", "w") as fd:
                for entry in self.entries:
                    if entry.passcode != DEFAULT_PASSCODE:
                        fd.write(f"{entry.bname}:{entry.bname}${entry.passcode}\n")
        # JOHN MODE
        if cracking_tool == "JOHN":
            with open(f"{SID}/{SID}-USR02-{cracking_tool}.bcode", "w") as fd:
                for entry in self.entries:
                    if entry.bcode != DEFAULT_BCODE:
                        fd.write(f"{entry.bname}:{entry.bname:<40}${entry.bcode}\n")
            with open(f"{SID}/{SID}-USR02-{cracking_tool}.passcode", "w") as fd:
                for entry in self.entries:
                    if entry.passcode != DEFAULT_PASSCODE:
                        fd.write(f"{entry.bname}:{entry.bname:<40}${entry.passcode}\n")

        # ISSHA
        with open(f"{SID}/{SID}-USR02.issha", "w") as fd:
            for entry in self.entries:
                if len(entry.ISSHA) != 0:
                    fd.write(f"{entry.BNAME}:{entry.ISSHA}\n")

        print(f"{bcolors.GREEN}[+] Traitement terminé{bcolors.ENDC}")
    
    def parse_potfile(self, potfile):
        """Parse potfile
        """
        with open(potfile, "r") as fd:
            for row in fd.readlines():
                try:
                    hash, password = row.strip().split(":", 1)
                except:
                    pass
                    #log("EOF potfile")
                # Testing for BCODE
                if hash.find('$') >= 0 and len(hash.split('$')[1]) == 16:
                    username = hash.split('$')[0]
                    obj = self.get_user_by_bname(username)
                    if obj:
                        obj.cracked_bcode = password 
                # Testing for PASSCODE
                elif hash.find('$') >= 0 and len(hash.split('$')[1]) == 40:
                    username = hash.split('$')[0]
                    obj = self.get_user_by_bname(username)
                    if obj:
                        obj.cracked_passcode = password
                # ISSHA
                elif hash.find('{x-issha, 1024}') >= 0:
                    obj = self.get_user_by_issha(hash)
                    if obj:
                        obj.cracked_iSSHA = password
                        obj.hash_type = "{x-issha, 1024}"
                elif hash.find('{x-isSHA512, 15000}') >= 0:
                    obj = self.get_user_by_issha(hash)
                    if obj:
                        obj.cracked_iSSHA = password
                        obj.hash_type = "{x-isSHA512, 15000}"
                else:
                    log(f"Unknown SAP hash {hash}")
                    sys.stderr.write("\n") 

    def parse_suim(self, SUIM_file):
        # Mode 1
        try:
            with open(SUIM_file, "rb") as fd:
                #log("SUIM - Mode 1")
                # Skip header
                for _ in range(10):  
                    if _ == 2:
                        suim_count = int(fd.readline().strip().decode().split(":")[1])
                    if _ == 6:
                        tcode = " ".join((fd.readline().strip().decode().split())).rsplit(" ", 1)[1]
                    next(fd)
                for line in fd:
                    row = line.strip()
                    if row[:5] != METADATA:
                        username = row.split(SEP)[1].decode().replace(" ", "")
                        obj = self.get_user_by_bname(username)
                        if obj:
                            obj.tcode.append(tcode)
        # Mode 2
        except:
            with open(SUIM_file, "rb") as fd:
                try:
                    log("SUIM - Mode 2")
                    # Skip header
                    for _ in range(9):  
                        if _ == 2:
                            row = fd.readline().strip().decode()
                            row = row.split("(")[1].split(" ")
                            suim_count = int(row[0])
                        if _ == 5:
                            tcode = " ".join((fd.readline().strip().decode().split())).rsplit(" ", 1)[1]
                        next(fd)
                    for line in fd:
                        row = line.strip()
                        if row[:5] != METADATA:
                            username = row.split(SEP)[1].decode().replace(" ", "")
                            obj = self.get_user_by_bname(username)
                            if obj:
                                obj.tcode.append(tcode)
                except:
                    pass

                try:
                    with open(SUIM_file, "rb") as fd:
                        try:
                            log("SUIM - Mode 3")
                            # Skip header
                            for _ in range(9):  
                                if _ == 0:
                                    suim_count = int(fd.readline().strip().decode().split("(")[1].split(" ")[0])
                                if _ == 3:
                                    tcode = " ".join((fd.readline().strip().decode().split())).rsplit(" ", 1)[1]
                                next(fd)
                            for line in fd:
                                row = line.strip()
                                if row[:5] != METADATA:
                                    username = row.split(SEP)[1].decode().replace(" ", "")
                                    obj = self.get_user_by_bname(username)
                                    if obj:
                                        obj.tcode.append(tcode)
                        except:
                            log(row)
                            log(f"Can't parse SUIM file, please check SUIM file {SUIM_file}")
                except:
                            log(f"Issue with SUIM file {SUIM_file}")



class USR02:
    def __init__(self):
        # Number Fields (NF)
        self.NF_mandant = 0
        self.NF_bname = 1
        self.NF_type = 5
        self.NF_bcode = 2
        self.NF_passcode = 33
        self.NF_iSSHA = 42
        self.NF_expired = 4
        self.NF_login_attempts = 7
        self.NF_locked = 8
        self.NF_date_locked = 41
        # Values
        self.status = ""
        self.sid = SID
        self.mandant = "" 
        self.bname = ""
        self.type = ""
        self.bcode = "0000000000000000"
        self.passcode = "0000000000000000000000000000000000000000"
        self.iSSHA = ""
        self.cracked_bcode = False
        self.cracked_passcode = False
        self.cracked_iSSHA = False
        self.password = ""
        self.hash_type = ""
        self.expired = ""
        self.login_attempts = ""
        self.locked = ""
        self.date_locked = ""
        self.tcode = []
        self.hide = False

    def parse_mandant(self, mandt):
        if len(mandt) > 0:
            self.mandant = mandt.decode()

    def parse_type(self, type):
        type = type.decode()
        if type == "A":
            self.type = f"{bcolors.GREEN}Dialog{bcolors.ENDC}"
        elif type == "B":
            self.type = f"{bcolors.YELLOW}Système{bcolors.ENDC}"
        elif type == "C":
            self.type = f"{bcolors.YELLOW}Communication{bcolors.ENDC}"
        elif type == "L":
            self.type = f"{bcolors.YELLOW}Réfer.{bcolors.ENDC}"
        elif type == "S":
            self.type = f"{bcolors.YELLOW}Service{bcolors.ENDC}"

    def is_lock(self, lock, date):
        if int(lock) != 0:
            self.locked = f"{bcolors.RED}LOCKED{bcolors.ENDC}"
            self.date_locked = date
        else:
            self.locked = f"{bcolors.GREEN}UNLOCKED{bcolors.ENDC}"

    def is_expired(self, expired):
        if expired != DEFAULT_DATE:
            target_date = datetime.strptime(expired, "%d.%m.%Y").date()
            current_date = datetime.now().date()
            if current_date >= target_date:
                self.expired = f"{bcolors.RED}EXPIRED{bcolors.ENDC}"
            else: 
                self.expired = f"{bcolors.YELLOW}{expired}{bcolors.ENDC}"
        else:
            self.expired = f"{bcolors.GREEN}ACTIVE{bcolors.ENDC}"

    def is_login_attempts(self, attempts):
        if int(attempts) > 0:
            self.login_attempts = f"{bcolors.RED}{attempts}{bcolors.ENDC}"
        else:
            self.login_attempts = f"{bcolors.GREEN}{attempts}{bcolors.ENDC}"

    def check_pwd_exists(self):
        if self.bcode == DEFAULT_BCODE and self.passcode == DEFAULT_PASSCODE and self.iSSHA == DEFAULT_ISSHA:
            log(f"No hash identified in USR02 for {self.bname}")

    def print_cracked_pwd(self):
        if self.cracked_iSSHA:
            self.password = self.cracked_iSSHA
            self.print_attr()
        elif self.cracked_passcode and self.iSSHA == DEFAULT_ISSHA:
            self.password = self.cracked_passcode
            self.hash_type = "PASSCODE"
            self.print_attr()
        elif self.cracked_bcode and self.passcode == DEFAULT_PASSCODE and self.iSSHA == DEFAULT_ISSHA:
            self.password = self.cracked_bcode
            self.hash_type = "BCODE"
            self.print_attr()

    def print_attr(self):
        if self.hide:
            self.password = '************'
        self.output = f"| {self.sid:3} | {self.bname:18} | {self.mandant:10} | {self.type:22} | {self.password:<18} | {self.hash_type:<20} | {self.locked:18} | {self.expired:19} | {self.login_attempts:23} | {', '.join(self.tcode):40} |"
        print(self.output)

    def printAttributes(self):
        print()
        print(bcolors.BLUE)
        print(self.sid)
        print(self.mandant)
        print(self.bname)
        print(self.type)
        print(self.bcode)
        print(self.passcode)
        print(self.iSSHA)
        print(self.password)
        print(bcolors.ENDC)


def open_USR02(USR02_manager, USR02_file, SE17=False):
    # USR02 VIA SE17
    if SE17: 
        use_mode_SE17(USR02_manager, USR02_file, SEP)
    # USR02 OPENING TABLE
    else:
        with open(USR02_file, "rb") as fd:
            # Skip 5 first lines
            for _ in range(5):
                next(fd)
            for line in fd:
                row = line.strip()
                if row[:5] != METADATA:
                    data = row.split(SEP)
                    parse_USR02(USR02_manager, data)
                    

def use_mode_SE17(USR02_manager, USR02_file, SEP):
    completed_chunk = False
    with open(USR02_file, "rb") as fd:
        # Skip header
        for _ in range(18):
            next(fd)
        for chunk, completed_chunk in read_chunks(fd, SEP):
            if len(chunk) == 0:
                break
            if completed_chunk:
                parse_USR02(USR02_manager, chunk)
    

def read_chunks(fd, SEP):
    while True:
        pattern = rb'\| |\|$'
        data = []
        chunk = b""
        # Structure 11 lignes, 12 quand y a un HASH ISSHA
        for _ in range(11):
            row = fd.readline().strip()
            if row[:5] != METADATA:
                chunk += row + b" "
            # Si y a un hash, on lit une ligne supplémentaire
            if _ == 8 and len(row) > 8:
                chunk += fd.readline().strip() + b" "

        chunk = re.split(pattern, chunk)
            
        for i in range(len(chunk)):
            if i not in (0, 20, 40, 45, 47, 49):
                data.append(chunk[i].strip())

        yield data, True

def parse_USR02(USR02_manager, data):
    entry = USR02()
    entry.sid = SID
    entry.bname = repr(data[entry.NF_bname].decode())[1:-1]
    entry.bcode = data[entry.NF_bcode].decode()
    entry.passcode = data[entry.NF_passcode].decode()
    entry.iSSHA = data[entry.NF_iSSHA].decode()
    entry.login_attempts = data[entry.NF_login_attempts].decode()
    entry.parse_mandant(data[entry.NF_mandant])
    entry.parse_type(data[entry.NF_type])
    entry.is_expired(data[entry.NF_expired].decode())
    entry.is_lock(data[entry.NF_locked].decode(), data[entry.NF_date_locked].decode())
    entry.is_login_attempts(data[entry.NF_login_attempts].decode())
    entry.check_pwd_exists()
    USR02_manager.add_entry(entry)


def parse_SUIM(BNAME, TCODE):
    """Parse TCODE executed according to BNAME
    """
    pass


def parse_RSECTAB(FILE):
    """Parse RSECTAB
    """
    pass

def usage():
    parser = argparse.ArgumentParser()

    # parameter --endpoint waits value like --endpoints <endpoint>
    parser.add_argument('--sid', required=True, help='SID')
    parser.add_argument('--mandant', type=int, help='Mandant (000-999) required except with se17 import mode')
    parser.add_argument('--usr02-file', required=True, help='USR02 file')
    parser.add_argument('--se17', action="store_true", help='USR02 Table exported via SE17')
    parser.add_argument('--hashcat-output', action="store_true", help='Generate hash output for hashcat: <SID>-USR02-HASHCAT.<TYPE>')
    parser.add_argument('--john-output', action="store_true", help='GEnerate hash output for john the ripper: <SID>-USR02-JOHN.<TYPE>')
    parser.add_argument('--potfile', help='Give potfile to identify compromised users')
    parser.add_argument('--suim_file', action='append', help='Give suim file[s]')
    parser.add_argument('--active-only', action='store_true', help='Show only active users (not expired or locked)')
    parser.add_argument('--dialog-only', action='store_true', help='Show Dialog users only')
    parser.add_argument('--hide-pwd', action='store_true', help='Hide passwords')
    # parameter --code waits value and got default value if not specified
    #parser.add_argument('--code', default='0101', help='give code')

    args = parser.parse_args()

    # SID FORMAT
    if (len(args.sid) != 3):
        log("SID error format, expected lenght == 3)")
        parser.print_help()
        sys.exit(1)

    # MANDANT
    ## MANDANT REQUIRED EXCEPT FOR SE17
    if (not(args.se17) and not(args.mandant)):
        log("Mandant required")
        parser.print_help()
        sys.exit(1)
    ## MANDANT FORMAT
    elif not(args.se17) and args.mandant > 999:
        log("Mandant error format, expected 000-999")
        parser.print_help()
        sys.exit(1)

    ## USR02 FILE EXISTS
    if args.usr02_file and not(os.path.exists(args.usr02_file)):
        log("USR02 file does not exist")
        parser.print_help()
        sys.exit(1)

    ## POTFILE EXISTS
    if args.potfile and not(os.path.exists(args.potfile)):
        log(f"{args.potfile} Potfile does not exist")
        parser.print_help()
        sys.exit(1)

    ## SUIM FILES EXIST
    if args.suim_file:
        for file in args.suim_file:
            if not(os.path.exists(file)):
                log(f"SUIM {file} does not exist")
                parser.print_help()
                sys.exit(1)

    return args


def main():
    global SID
    args = usage()
    SID = args.sid

    if args.mandant: 
        MANDANT = args.mandant

    usr02_manager = USR02_manager()
    open_USR02(usr02_manager, args.usr02_file, args.se17)

    # Generate HASHCAT output
    if args.hashcat_output:
        usr02_manager.generate_hash_output("HASHCAT")

    # Generate JOHN output
    if args.john_output:
        usr02_manager.generate_hash_output("JOHN")

    if args.potfile:
        usr02_manager.parse_potfile(args.potfile)

    if args.suim_file:
        for file in args.suim_file:
            usr02_manager.parse_suim(file)

    show_active_only = True if args.active_only else False
    show_dialog_only = True if args.dialog_only else False
    hide_passwd = True if args.hide_pwd else False
    usr02_manager.print_all(show_active_only, show_dialog_only, hide_passwd)
    #obj = USR02_manager.get_user_by_bname("EXXMCO3")

    

main()
"""
# Fichier d'entrée (texte, CSV, TSV, etc.)
input_file = "input.txt"

# Fichier de sortie Excel
output_file = "output.xlsx"

# Lis le fichier texte (séparateur = virgule, adapte si besoin)
df = pd.read_csv(input_file, sep=",", header=None)

# Headers uniquement dans le fichier Excel
headers = ["Nom", "Prénom", "Âge"]

# Exporte en Excel (.xlsx)
df.to_excel(output_file, index=False)

print("Export terminé :", output_file)
"""

