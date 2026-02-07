#/usr/bin/env python3

import os
import re
import sys
import attrs
import argparse
from datetime import datetime
#import pandas as pd

# CONST
SEP=b"|"
METADATA=b"-----"
STANDARD_HEADER_LINES = 5
SE17_HEADER_LINES = 18
SE17_CHUNK_SIZE = 11
SE17_SKIP_INDICES = (0, 20, 40, 45, 47, 49)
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
    sys.stderr.write(f"  {MSG}\n")

def log_error(MSG):
    log(f"{bcolors.LIGHTRED}[!] {MSG}{bcolors.ENDC}")

def log_info(MSG):
    log(f"{bcolors.DARKGREY}[i] {MSG}{bcolors.ENDC}")

def log_success(MSG):
    log(f"{bcolors.GREEN}{MSG}[+] {bcolors.ENDC}")

class USR02_manager:
    def __init__(self, mandant=None):
        self.entries = []
        self.bname_index = {}
        self.type_index = {}
        self.iSSHA_index = {}
        self.mandant = mandant

    def add_entry(self, usr02_obj):
        """Ajoute un objet USR02 et met à jour tous les index"""
        if self.mandant:
            usr02_obj.mandant = self.mandant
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
            count += 1
            if hide_pwd:
                entry.hide = True

            # TO FIX LATER
            #   
            if active:
                if ("ACTIVE" in entry.expired ) and ("UNLOCKED" in entry.locked):
                    if dialog:
                        if ("Dial" in entry.type):
                            entry.print_attr()
                    else:
                        entry.print_attr()
            else:
                if dialog:
                    if ("Dial" in entry.type):
                        entry.print_attr()
                    else:
                        entry.print_attr()
                else:
                    entry.print_attr()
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

        log_success("Hash files generated successfully")
    
    def parse_potfile(self, potfile):
        """Parse potfile
        """
        with open(potfile, "r") as fd:
            for row in fd.readlines():
                try:
                    hash, password = row.strip().split(":", 1)
                except Exception as e:
                    log_error(f"Issue on row: '{row.strip()}' with the error: {e}'")
                    log_error("Error when reading potfile hash, expected format: 'HASH:PASSWORD'")
                    sys.exit(1)

                # Testing for BCODE
                if hash.find('$') >= 0 and len(hash.split('$')[1]) == 16:
                    username = hash.split('$')[0]
                    obj = self.get_user_by_bname(username)
                    if obj:
                        obj.cracked_passwords["bcode"] = password
                # Testing for PASSCODE
                elif hash.find('$') >= 0 and len(hash.split('$')[1]) == 40:
                    username = hash.split('$')[0]
                    obj = self.get_user_by_bname(username)
                    if obj:
                        obj.cracked_passwords["passcode"] = password
                # ISSHA
                elif hash.find('{x-issha, 1024}') >= 0:
                    obj = self.get_user_by_issha(hash)
                    if obj:
                        obj.cracked_passwords["x-issha"] = password
                        obj.hash_type = "{x-issha, 1024}"
                elif hash.find('{x-isSHA512, 15000}') >= 0:
                    obj = self.get_user_by_issha(hash)
                    if obj:
                        obj.cracked_passwords["x-issha"] = password
                        obj.hash_type = "{x-isSHA512, 15000}"
                else:
                    log_error(f"Unknown SAP hash {hash}")

                if obj:
                    obj.set_cracked_passwd()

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
    # CONST of the class USR02
    FIELD_POSITIONS = {
            'mandant': 0,
            'bname': 1, 
            'type': 5,
            'bcode': 2,
            'passcode': 33,
            'iSSHA': 42,
            'expired': 4,
            'login_attempts': 7,
            'locked': 8,
            'date_locked': 41
        }

    USER_TYPES = {
        'A': ('Dialog', bcolors.GREEN),
        'B': ('Système', bcolors.YELLOW),
        'C': ('Communication', bcolors.YELLOW), 
        'L': ('Réfer.', bcolors.YELLOW),
        'S': ('Service', bcolors.YELLOW)
    }

    def __init__(self):
        # Field positions
        for field, pos in self.FIELD_POSITIONS.items():
            setattr(self, f'NF_{field}', pos)

        # Values
        self.status = ""
        self.sid = SID
        self.mandant = "" 
        self.bname = ""
        self.type = ""
        self.bcode = DEFAULT_BCODE
        self.passcode = DEFAULT_PASSCODE
        self.iSSHA = DEFAULT_ISSHA

        # States
        self.cracked_passwords = {
            'bcode': False,
            'passcode': False,
            'x-issha': False
        }

        self.password = ""
        self.hash_type = ""
        self.expired = False
        self.login_attempts = ""
        self.locked = False
        self.date_locked = ""
        self.tcode = []
        self.hide = False

    def parse_mandant(self, mandt):
        """Parse mandant"""
        if len(mandt) > 0:
            self.mandant = mandt.decode()

    def parse_type(self, type):
        """Parse account type"""
        # Take the first letter of the account type (A, B, C, L, S)
        type = type.decode().replace(" ","")[0]
        if type in self.USER_TYPES:
            label, color = self.USER_TYPES[type]
            self.type = f"{color}{label}{bcolors.ENDC}"

    def is_locked(self, locked, date):
        """Check if the account is locked"""
        if locked:
            self.locked = f"{bcolors.RED}LOCKED{bcolors.ENDC}"
            self.date_locked = date
        else:
            self.locked = f"{bcolors.GREEN}UNLOCKED{bcolors.ENDC}"

    def is_expired(self, expired):
        """Check if the account is expired"""
        if not(expired) or expired == DEFAULT_DATE:
            self.expired = f"{bcolors.GREEN}ACTIVE{bcolors.ENDC}"

        else:
            target_date = datetime.strptime(expired, "%d.%m.%Y").date()
            current_date = datetime.now().date()

            if current_date >= target_date:
                self.expired = f"{bcolors.RED}EXPIRED{bcolors.ENDC}"
            else: 
                self.expired = f"{bcolors.YELLOW}{expired}{bcolors.ENDC}"
            
    def is_login_attempts(self, attempts):
        """Parse login attempts"""
        if int(attempts) > 0:
            self.login_attempts = f"{bcolors.RED}{attempts}{bcolors.ENDC}"
        else:
            self.login_attempts = f"{bcolors.GREEN}{attempts}{bcolors.ENDC}"

    def check_pwd_exists(self):
        """Check if no hash exists in USR02 for a user"""
        if self.bcode == DEFAULT_BCODE and self.passcode == DEFAULT_PASSCODE and self.iSSHA == DEFAULT_ISSHA:
            log_info(f"No hash identified in USR02 for {self.bname}")

    def set_cracked_passwd(self):
        """Priority: iSSHA > PASSCODE > BCODE"""
        if self.cracked_passwords["x-issha"]:
            self.password = self.cracked_passwords["x-issha"]
        elif self.cracked_passwords["passcode"] and self.iSSHA == DEFAULT_ISSHA:
            self.password = self.cracked_passwords["passcode"]
            self.hash_type = "PASSCODE"
        elif self.cracked_passwords["bcode"] and self.passcode == DEFAULT_PASSCODE and self.iSSHA == DEFAULT_ISSHA:
            self.password = self.cracked_passwords["bcode"]
            self.hash_type = "BCODE"


    def print_attr(self):
        if self.hide and len(self.hash_type) > 0:
            self.password[2:] = '************'

        self.output = f"| {self.sid:3} | {self.bname:18} | {self.mandant:<10} | " \
                    + f"{self.type:22} | {self.password:<18} | {self.hash_type:<20} | " \
                    + f"{self.locked:18} | {self.expired:19} | {self.login_attempts:23} | {', '.join(self.tcode):40} |"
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
    """Parse USR02 file according to the SE16 or SE17 mode"""
    # USR02 with SE17
    if SE17:
        log_info(f"Mode SE17 enabled for {USR02_file}")
        use_mode_SE17(USR02_manager, USR02_file)
    else:
        log_info(f"Mode SE16 enabled for {USR02_file}")
        parse_standard_format(USR02_manager, USR02_file)
        

def parse_standard_format(USR02_manager, USR02_file):
    """SE16 Mode"""
    with open(USR02_file, "rb") as fd:
        # Skip header
        for _ in range(STANDARD_HEADER_LINES):
            next(fd)
        for line in fd:
            row = line.strip()
            if row[:5] != METADATA:
                data = row.split(SEP)
                parse_USR02(USR02_manager, data)
                    

def use_mode_SE17(USR02_manager, USR02_file):
    """SE17 Mode"""
    completed_chunk = False
    with open(USR02_file, "rb") as fd:
        # Skip header
        for _ in range(SE17_HEADER_LINES):
            next(fd)
        for chunk, completed_chunk in read_chunks(fd, SEP):
            if not chunk:
                break
            if completed_chunk:
                parse_USR02(USR02_manager, chunk)
    

def read_chunks(fd, SEP):
    """Enables to read the specific & painfull structure in SE17 mode"""
    while True:
        pattern = rb'\| |\|$'
        data = []
        chunk = b""

        # Each struct is made of 11 lines
        for _ in range(SE17_CHUNK_SIZE):
            row = fd.readline().strip()
            if row[:5] != METADATA:
                chunk += row + b" "
            # Except when there is a i-ssha hash, it is 12 lines
            # So I do an additional fd.readline()
            if _ == 8 and len(row) > 8:
                chunk += fd.readline().strip() + b" "

        chunk = re.split(pattern, chunk)
        
        # Delete superflu data
        for i in range(len(chunk)):
            if i not in SE17_SKIP_INDICES:
                data.append(chunk[i].strip())

        yield data, True


def parse_USR02(USR02_manager, data):
    """Create usr02 entries and add them to the manager"""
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
    entry.is_locked(data[entry.NF_locked].decode(), data[entry.NF_date_locked].decode())
    entry.is_login_attempts(data[entry.NF_login_attempts].decode())
    entry.check_pwd_exists()
    USR02_manager.add_entry(entry)


def validate_args(args, parser):
    """Validate all args"""
    errors = []

    # SID format
    if (len(args.sid) != 3):
        errors.append("SID error format, expected lenght == 3)")

    # Mandant
    ## Mandant required except for se17
    if (not(args.se17) and not(args.mandant)):
        errors.append("Mandant required")

    ## Mandant format
    elif not(args.se17) and args.mandant > 999:
        errors.append("Mandant error format, expected 000-999")

    ## USR02 file exists
    if args.usr02_file and not(os.path.exists(args.usr02_file)):
        errors.append("USR02 file does not exist")

    ## Potfile exists
    if args.potfile and not(os.path.exists(args.potfile)):
        errors.append(f"{args.potfile} Potfile does not exist")

    ## SUIM FILES EXIST
    if args.suim_file:
        for file in args.suim_file:
            if not(os.path.exists(file)):
                errors.append(f"SUIM {file} does not exist")
    
    if errors:
        print()
        for error in errors:
            log(f"❌ {error}")
        print()
        parser.print_help()
        sys.exit(1)


def usage():
    """Parse arguments"""
    parser = argparse.ArgumentParser()

    parser.add_argument('--sid', required=True, help='SID')
    parser.add_argument('--mandant', type=int, help='Mandant (000-999) required except with se17 import mode')
    parser.add_argument('--usr02-file', required=True, help='USR02 file exported via SE16,SE16N (unconverted format)')
    parser.add_argument('--se17', action="store_true", help='USR02 Table exported via SE17 (unconverted format)')
    parser.add_argument('--hashcat-output', action="store_true", help='Generate hash output for hashcat: <SID>-USR02-HASHCAT.<TYPE>')
    parser.add_argument('--john-output', action="store_true", help='GEnerate hash output for john the ripper: <SID>-USR02-JOHN.<TYPE>')
    parser.add_argument('--potfile', help='Give potfile to identify compromised users')
    parser.add_argument('--suim_file', action='append', help='Give suim file[s] (unconverted format)')
    parser.add_argument('--active-only', action='store_true', help='Show only active users (not expired or locked)')
    parser.add_argument('--dialog-only', action='store_true', help='Show Dialog users only')
    parser.add_argument('--hide-pwd', action='store_true', help='Hide passwords')

    args = parser.parse_args()
    validate_args(args, parser)

    return args


def main():
    print()
    global SID
    args = usage()
    SID = args.sid

    config = {
        'mandant': args.mandant if args.mandant else None,
        'show_active_only': args.active_only,
        'show_dialog_only': args.dialog_only,
        'hide_passwd': args.hide_pwd
    }


    usr02_manager = USR02_manager(config['mandant'])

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

    usr02_manager.print_all(config['show_active_only'], config['show_dialog_only'], config['hide_passwd'])

main()
