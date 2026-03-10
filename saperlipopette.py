#/usr/bin/env python3


import re
import sys
import argparse
from pathlib import Path
from datetime import datetime
import pandas as pd

# CONST
SID = ""
SEPARATOR=b"|"
METADATA=b"-----"
STANDARD_HEADER_LINES = 5
CSV_HEADER_LINES = 5
CSV_SEPARATOR = ";"
SE17_HEADER_LINES = 18
SE17_CHUNK_SIZE = 11
SE17_SKIP_INDICES = (0, 20, 40, 45, 47, 49)
DEFAULT_BCODE = "0000000000000000"
DEFAULT_PASSCODE = "0000000000000000000000000000000000000000"
DEFAULT_ISSHA = ""
DEFAULT_DATE = "00.00.0000"
X_ISSHA_1024 = '{x-issha, 1024}'
X_ISSHA_15000 = '{x-isSHA512, 15000}'
BCODE_LEN = 16
PASSCODE_LEN = 40
X_ISSHA_1024_LEN = 59
X_ISSHA_15000_LEN = 147


class bcolors:
    BOLD = '\033[1m'
    RED = '\033[31m'
    GREEN = '\033[32m'
    BLUE = '\033[34m'
    CYAN = '\033[36m'
    DARKGREY = '\033[90m'
    LIGHTRED = '\033[91m'
    LIGHTGREEN = '\033[92m'
    YELLOW = '\033[93m'
    LIGHTBLUE = '\033[94m'
    LIGHTCYAN = '\033[96m'
    ENDC = '\033[0m'


def log(MSG):
    sys.stderr.write(f"  {MSG}\n")

def log_header(MSG):
    sys.stderr.write(f"{bcolors.BOLD}  ======== {MSG} ======== {bcolors.ENDC}\n")

def log_error(MSG):
    log(f"{bcolors.LIGHTRED}[!] {MSG}{bcolors.ENDC}")

def log_info(MSG):
    log(f"{bcolors.DARKGREY}[i] {MSG}{bcolors.ENDC}")

def log_success(MSG):
    log(f"{bcolors.GREEN}[+] {MSG} {bcolors.ENDC}")

class USR02_manager:
    def __init__(self, sid=None):
        self.entries = []
        self.bname_index = {}
        self.type_index = {}
        self.x_issha_index = {}
        self.sid = sid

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
        if usr02_obj.x_issha:
            if usr02_obj.x_issha not in self.x_issha_index:
                self.x_issha_index[usr02_obj.x_issha] = []
            self.x_issha_index[usr02_obj.x_issha] = index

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
        return self.x_issha_index.get(issha, -1)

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

    def export_hash_format(self, cracking_tool):
        """Generate hash files for hashcat and/or john"""
        # Create SID directory to put hash files in it
        output_dir = Path(self.sid)
        output_dir.mkdir(exist_ok=True)

        # Configuration formats
        formats = {
            "HASHCAT": {
                "bcode": "{bname}:{bname}${bcode}",
                "passcode": "{bname}:{bname}${passcode}",
            },
            "JOHN": {
                "bcode": "{bname}:{bname:<40}${bcode}",
                "passcode": "{bname}:{bname:<40}${passcode}", 
            },
            "BOTH": {
                "x-issha":"{bname}:{x_issha}"
            }
        }

        output_hash = [
            'bcode',
            'passcode',
            'x-issha_1024',
            'x-issha_15000'
        ]

        for hash in output_hash:
            if hash == 'bcode' or hash == 'passcode':
                output_file = f"{SID}/{SID}-USR02-{cracking_tool}.{hash}"
            else:
                output_file = f"{SID}/{SID}-USR02.{hash}"

            with open(output_file, "w") as fd:
                for entry in self.entries:
                    if (hash == 'bcode' and entry.bcode != DEFAULT_BCODE):
                        fd.write(f'{formats[cracking_tool][hash].format(bname=entry.bname, bcode=entry.bcode)}\n')
                    if (hash == 'passcode' and entry.passcode != DEFAULT_PASSCODE):
                        fd.write(f'{formats[cracking_tool][hash].format(bname=entry.bname, passcode=entry.passcode)}\n')
                    elif (hash == 'x-issha_1024') and X_ISSHA_1024 in entry.x_issha:
                        fd.write(f'{formats["BOTH"]["x-issha"].format(bname=entry.bname, x_issha=entry.x_issha)}\n')
                    elif (hash == 'x-issha_15000') and X_ISSHA_15000 in entry.x_issha:
                        fd.write(f'{formats["BOTH"]["x-issha"].format(bname=entry.bname, x_issha=entry.x_issha)}\n')

        log_success(f"Hash files generated successfully in {SID} directory")
              

    def parse_potfile(self, potfile):
        """Parse potfile"""
        with open(potfile, "r") as fd:
            for row in fd.readlines():
                try:
                    hash, password = row.strip().split(":", 1)
                except Exception as e:
                    log_error(f"Issue on row: '{row.strip()}' with the error: {e}'")
                    log_error("Error when reading potfile hash, expected format: 'HASH:PASSWORD'")
                    sys.exit(1)

                if hash.find('$') >= 0:
                    username, hash = hash.split('$')
                    # Testing for BCODE
                    if len(hash) == BCODE_LEN:
                        obj = self.get_user_by_bname(username)
                        if obj and obj.bcode == hash:
                            obj.cracked_passwords["bcode"] = password
                    # Testing for PASSCODE
                    if len(hash) == PASSCODE_LEN:
                        obj = self.get_user_by_bname(username)
                        if obj and obj.passcode == hash:
                            obj.cracked_passwords["passcode"] = password
    
                # ISSHA
                elif hash.find(X_ISSHA_1024) >= 0 and len(hash) == X_ISSHA_1024_LEN:
                    log_info(f"X_ISSHA_1024 FOUND")
                    obj = self.get_user_by_issha(hash)
                    if obj and obj.x_issha == hash:
                        obj.cracked_passwords["x-issha"] = password
                        obj.hash_type = X_ISSHA_1024
                elif hash.find(X_ISSHA_15000) >= 0 and len(hash) == X_ISSHA_15000_LEN:
                    log_info(f"X_ISSHA_15000 FOUND")
                    obj = self.get_user_by_issha(hash)
                    if obj and obj.x_issha == hash:
                        obj.cracked_passwords["x-issha"] = password
                        obj.hash_type = X_ISSHA_15000
                else:
                    log_error(f"Unknown SAP hash {hash}")

                if obj:
                    obj.set_cracked_passwd()


    def export_hash_wordlist(self):
        """Export wordlist bcode, passcode, x-issha"""
        output_dir = Path(self.sid)
        output_dir.mkdir(exist_ok=True)

        fd_bcode = open(f"{self.sid}/wordlist.bcode", "w")
        fd_passcode = open(f"{self.sid}/wordlist.passcode", "w")
        fd_x_issha = open(f"{self.sid}/wordlist.x_issha", "w")

        for entry in self.entries:
            if entry.cracked_passwords['bcode']:
                #fd_bcode.write(f"{entry.bname}:{entry.cracked_passwords['bcode']}\n")
                fd_bcode.write(f"{entry.cracked_passwords['bcode']}\n")
            if entry.cracked_passwords['passcode']:
                #fd_passcode.write(f"{entry.bname}:{entry.cracked_passwords['passcode']}\n")
                fd_passcode.write(f"{entry.cracked_passwords['passcode']}\n")
            if entry.cracked_passwords['x-issha']:
                #fd_x_issha.write(f"{entry.bname}:{entry.cracked_passwords['x-issha']}\n")
                fd_x_issha.write(f"{entry.cracked_passwords['x-issha']}\n")

        fd_bcode.close()
        fd_passcode.close()
        fd_x_issha.close()


    def test_suim_modes(self, SUIM_file):
        """3 SUIM format differents to test..."""
        SUIM_MODES = [
            {
                "mode": 1,
                "header_skip": 10,
                "suim_count_index": 2,
                "tcode_index": 6
            },
            {
                "mode": 2,
                "header_skip": 9,
                "suim_count_index": 2,
                "tcode_index": 5,
            },
            {
                "mode": 3,
                "header_skip": 9,
                "suim_count_index": 0,
                "tcode_index": 3,
            }
        ]

        try:
            for mode in SUIM_MODES:
                log_info(f'Testing SUIM mode {mode["mode"]}')
                ret = self.open_suim_file(SUIM_file, mode)
                if ret:
                    break
            if not(ret):
                log_error("Error when reading SUIM files, all mode are not working...")
            
        except Exception as e:
            log_error(e)
            log_error(f'Error reading SUIM with mode {mode["mode"]}')


    def open_suim_file(self, SUIM_file, mode):
        """Parse SUIM file"""
        try:
            with open(SUIM_file, "rb") as fd:
                for _ in range (mode["header_skip"]):
                    if _ == mode["suim_count_index"]:
                        row = fd.readline().strip().decode()
                        if mode["mode"] == 1:
                            suim_count = int(row.split(":")[1])
                        elif mode["mode"] == 2 or mode["mode"] == 2:
                            suim_count = int(row.split("(")[1].split(" ")[0])
                    if _ == mode["tcode_index"]:
                        tcode = " ".join((fd.readline().strip().decode().split())).rsplit(" ", 1)[1]
                    next(fd)

                for line in fd:
                    row = line.strip()
                    if row[:5] != METADATA:
                        username = row.split(SEPARATOR)[1].decode().replace(" ", "")
                        obj = self.get_user_by_bname(username)
                        if obj:
                            obj.tcode.append(tcode)
                return True
        except:
            return False

    def get_total_pwd(self):
        """Total pwd"""

        all = {
            'bcode': 0,
            'passcode': 0,
            'x-issha_1024': 0,
            'x-issha_15000': 0
        }

        count = {
            'bcode': 0,
            'passcode': 0,
            'x-issha_1024': 0,
            'x-issha_15000': 0
        }
        
        for entry in self.entries:
            if entry.bcode != DEFAULT_BCODE:
                all['bcode'] += 1
            if entry.passcode != DEFAULT_PASSCODE:
                all['passcode'] += 1
            if entry.x_issha != DEFAULT_ISSHA and X_ISSHA_1024 in entry.x_issha:
                all['x-issha_1024'] += 1
            elif entry.x_issha != DEFAULT_ISSHA and X_ISSHA_15000 in entry.x_issha:
                all['x-issha_15000'] += 1

        return all


    def get_stats_pwd_type(self, entry):
        """Stats on bcode, passcode and x-iSSHA"""
        count = {
            'bcode': 0,
            'passcode': 0,
            'x-issha_1024': 0,
            'x-issha_15000': 0
        }

        if entry.cracked_passwords['bcode']:
            count['bcode'] += 1
        if entry.cracked_passwords['passcode']:
            count['passcode'] += 1
        if entry.cracked_passwords['x-issha'] and X_ISSHA_1024 in entry.x_issha:
            count['x-issha_1024'] += 1
        elif entry.cracked_passwords['x-issha'] and X_ISSHA_15000 in entry.x_issha:
            count['x-issha_15000'] += 1
        
        return count


    def filter_entries(self, active_only=False, dialog_only=False, pwned_only=False):
        """Filter entries according criterias"""
        def matches_criteria(entry):
            # active filter
            if active_only:
                is_active = ("EXPIRED" not in entry.expired) and ("UNLOCKED" in entry.locked)
                if not is_active:
                    return False
            
            # dialog filter
            if dialog_only:
                is_dialog = "Dial" in entry.type
                if not is_dialog:
                    return False

            # pwned filter
            if pwned_only:
                is_pwned = len(entry.hash_type) > 0
                if not is_pwned:
                    return False
            
            return True

        return [entry for entry in self.entries if matches_criteria(entry)]


    def print_all(self, active=False, dialog=False, pwned=False, hide_pwd=False):
        """Affiche tout """

        filtered_entries = self.filter_entries(active, dialog, pwned)
        all = self.get_total_pwd()
        count_cracked_pwd = 0
        count = {
            'bcode': 0,
            'passcode': 0,
            'x-issha_1024': 0,
            'x-issha_15000': 0
        }

        header_line = f" | {'---':3} | {'-----------------':18} | {'----------':10} | {'-------------':13} | {'----------------':<18} | {'-------------------':<20} | {'-------------':13} | {'----------':10} | {'--------------':10} | {'--------------------------------------------':45}"
        header = f" | {'SID':3} | {'BNAME':18} | {'MANDANT':10} | {'TYPE':13} | {'PASSWORD':<18} | {'CRACKED HASH TYPE':<20} | {'LOCKED':13} | {'EXPIRED':10} | {'LOGIN ATTEMPTS':10} | {'TCODE':45}"
        print()
        print(header)
        print(header_line)
      
        for entry in filtered_entries:
            if hide_pwd:
                entry.hide = True

            if len(entry.hash_type) > 0:
                count_cracked_pwd += 1
            
            stats = self.get_stats_pwd_type(entry)
            for key in count:
                count[key] += stats[key]

            entry.print_attr()

        print(header_line)
        print()

        log_header("STATS")
        log_success(f'{len(filtered_entries)} entries displayed out of {len(self.entries)}')
        log_success(f'{count_cracked_pwd} users with cracked passwords out of {len(filtered_entries)}')
        
        for key in count:
            log_success(f'- {count[key]} {key.upper()} cracked out of {all[key]}')


    def clean_colors(self, text):
        ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
        return ansi_escape.sub('', text)


    def export_to_excel(self):
        """Export to excel file"""
        output_file=f'USR02-export.xlsx'
        log_info("Preparing data to export...")
        data = []
        for entry in self.entries:
            row = {
                'SID': self.sid,
                'BNAME': entry.bname,
                'MANDANT': str(entry.mandant),
                'TYPE': self.clean_colors(entry.type),
                'PASSWORD': entry.password,
                'CRACKED HASH TYPE': entry.hash_type,
                'LOCKED': self.clean_colors(entry.locked),
                'EXPIRED': self.clean_colors(entry.expired),
                'LOGIN ATTEMPTS': self.clean_colors(entry.login_attempts),
                'TCODE': ', '.join(entry.tcode) if len(entry.tcode) > 0 else '',
                'BCODE HASH': entry.bcode,
                'BCODE VALUE': entry.cracked_passwords['bcode'] if entry.cracked_passwords['bcode'] else '',
                'PASSCODE HASH': entry.passcode,
                'PASSCODE VALUE': entry.cracked_passwords['passcode'] if entry.cracked_passwords['passcode'] else '',
                'X-ISSHA HASH': entry.x_issha,
                'X-ISSHA VALUE': entry.cracked_passwords['x-issha'] if entry.cracked_passwords['x-issha'] else '',
                'LAST CONNECTION': entry.last_conn,
                'MDP INITIAL': entry.mdp_initial,
                'MDP STATUS': entry.mdp_status,
                'MDP HISTORY': entry.mdp_history,
                'START VALIDITY': entry.start_validity


            }
            data.append(row)

        df = pd.DataFrame(data)
        
        mode = 'a' if Path(output_file).is_file() else 'w'
        writer_kwargs = {
            'engine': 'openpyxl',
            'mode': mode
        }
        # Le mode 'w' n'accepte pas l'option if_sheet_exists
        if mode == 'a':
            writer_kwargs['if_sheet_exists'] = 'replace'

        log_info(f'Starting to export results into {output_file}...')

        with pd.ExcelWriter(output_file, **writer_kwargs) as writer:
            sheet_name = f'{self.sid}-USR02'

            log_info(f'Creating sheet: {sheet_name}')
            df.to_excel(writer, sheet_name=sheet_name, index=False)

            worksheet = writer.sheets[sheet_name]

            # Formatage basique avec openpyxl
            from openpyxl.styles import Font, Alignment, PatternFill, Border, Side

            # Style header
            header_font = Font(bold=True, color='FFFFFF')
            header_fill = PatternFill(start_color='00205B', end_color='00205B', fill_type='solid')
            header_alignment = Alignment(horizontal='center', vertical='center')

            # Style contenu
            center_alignment = Alignment(horizontal='center', vertical='center')
            gray_fill = PatternFill(start_color='F5F5F5', end_color='F5F5F5', fill_type='solid')

            # Appliquer le style aux headers
            for col_num in range(1, len(df.columns) + 1):
                cell = worksheet.cell(row=1, column=col_num)
                cell.font = header_font
                cell.fill = header_fill
                cell.alignment = header_alignment

            # Largeurs des colonnes
            column_widths = {
                'A': 8,   # SID
                'B': 15,  # BNAME  
                'C': 10,  # MANDANT
                'D': 15,  # TYPE
                'E': 15,  # PASSWORD
                'F': 20,  # CRACKED HASH TYPE
                'G': 15,  # LOCKED
                'H': 12,  # EXPIRED
                'I': 20,  # LOGIN ATTEMPTS
                'J': 40,  # TCODE
                'K': 22,  # BCODE HASH
                'L': 20,  # BCODE VALUE
                'M': 45,  # PASSCODE HASH
                'N': 20,  # PASSCODE VALUE
                'O': 60,  # X-ISSHA HASH
                'P': 20,  # X-ISSHA VALUE
                'Q': 17,  # LAST CONNECTION
                'R': 12,  # MDP INITIAL
                'S': 12,  # MDP STATUS
                'T': 15,  # MDP HISTORY
                'U': 15,  # START VALIDITY
                
            }
            
            for col_letter, width in column_widths.items():
                worksheet.column_dimensions[col_letter].width = width

            # Centrer tout le contenu et rayures zebra
            for row_num, row in enumerate(worksheet.iter_rows(min_row=2), 2):
                for cell in row:
                    cell.alignment = center_alignment
                    # Rayures zebra (lignes paires en gris)
                    if row_num % 2 == 0:
                        cell.fill = gray_fill

        log_success(f'Successfully exported data to {output_file}')


class USR02:
    # CONST of the class USR02
    FIELD_POSITIONS = {
            'mandant': 0,
            'bname': 1,
            'bcode': 2,
            'expired': 4,
            'type': 5,
            'start_validity': 3,
            'login_attempts': 7,
            'locked': 8,
            'last_conn': 12,
            'passcode': 33,
            'mdp_status': 35,
            'mdp_history': 37,
            'mdp_initial': 40,
            'date_locked': 41,
            'x_issha': 42,
        }

    USER_TYPES = {
        'A': ('Dialog', bcolors.GREEN),
        'B': ('Système', bcolors.YELLOW),
        'C': ('Communication', bcolors.YELLOW), 
        'L': ('Réfer.', bcolors.YELLOW),
        'S': ('Service', bcolors.YELLOW)
    }

    def __init__(self, mode):
        # Field positions
        ## If SE16 mode selected, there are 2 empty fields at the beginning
        ## So we have to move the position for 2 steps
        ## ⚠️ peut etre gérer le positionnement du BNAME ?
        shift_pos = 2 if mode == "SE16" else 0
        shift_pos = -1 if mode == "CSV" else 0
        for field, pos in self.FIELD_POSITIONS.items():
            setattr(self, f'NF_{field}', pos + shift_pos)

        # Values
        self.status = ""
        self.sid = SID
        self.mandant = "" 
        self.bname = ""
        self.type = ""
        self.bcode = DEFAULT_BCODE
        self.passcode = DEFAULT_PASSCODE
        self.x_issha = DEFAULT_ISSHA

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
        self.mdp_initial = ""
        self.mdp_history = ""
        self.mdp_status = ""
        self.start_validity = ""
        self.last_conn = ""

    def parse_mandant(self, mandt):
        """Parse mandant"""
        if len(mandt) > 0:
            self.mandant = mandt.decode()

    def parse_type(self, type):
        """Parse account type"""
        type = type.decode().replace(" ","")[0]
        if type in self.USER_TYPES:
            label, color = self.USER_TYPES[type]
            self.type = f"{color}{label}{bcolors.ENDC}"

    def convert_to_date(self, date_sap):
        res = ""
        if date_sap not in (DEFAULT_DATE, ""):
            try:
                res = datetime.strptime(date_sap, "%d/%m/%Y").date()
            except:
                res = datetime.strptime(date_sap, "%d.%m.%Y").date()
        return res

    def is_locked(self, locked, date):
        """Check if the account is locked
        0 : unlocked
        32 : locked by the central admin of the ACU (no idea what it is)
        64 : locked by the admin
        128 : locked due to too many login attempts error
        """
        if int(locked) != 0:
            self.locked = f"{bcolors.RED}LOCKED ({locked}){bcolors.ENDC}"
            self.date_locked = date
        else:
            self.locked = f"{bcolors.GREEN}UNLOCKED{bcolors.ENDC}"

    def is_expired(self, expired):
        """Check if the account is expired"""
        if not(expired) or expired == DEFAULT_DATE:
            self.expired = f"{bcolors.GREEN}ACTIVE{bcolors.ENDC}"

        else:
            try:
                target_date = datetime.strptime(expired, "%d.%m.%Y").date()
            except:
                target_date = datetime.strptime(expired, "%d/%m/%Y").date()
            current_date = datetime.now().date()

            if current_date >= target_date:
                self.expired = f"{bcolors.RED}EXPIRED{bcolors.ENDC}"
            else: 
                self.expired = f"{bcolors.YELLOW}{expired}{bcolors.ENDC}"
            
    def is_login_attempts(self, attempts):
        """Parse login attempts field"""
        if int(attempts) > 0:
            self.login_attempts = f"{bcolors.RED}{attempts}{bcolors.ENDC}"
        else:
            self.login_attempts = f"{bcolors.GREEN}{attempts}{bcolors.ENDC}"

    def check_pwd_exists(self):
        """Print if no hash exists in USR02 for a user"""
        if self.bcode == DEFAULT_BCODE and self.passcode == DEFAULT_PASSCODE and self.x_issha == DEFAULT_ISSHA:
            log_info(f"No hash identified in USR02 for {self.bname}")

    def set_cracked_passwd(self):
        """Priority: x_issha > PASSCODE > BCODE"""
        if self.cracked_passwords["x-issha"]:
            self.password = self.cracked_passwords["x-issha"]
        elif self.cracked_passwords["passcode"] and self.x_issha == DEFAULT_ISSHA:
            self.password = self.cracked_passwords["passcode"]
            self.hash_type = "PASSCODE"
        elif self.cracked_passwords["bcode"] and self.passcode == DEFAULT_PASSCODE and self.x_issha == DEFAULT_ISSHA:
            self.password = self.cracked_passwords["bcode"]
            self.hash_type = "BCODE"

    def print_attr(self):
        """Print nice output"""
        if self.hide and len(self.hash_type) > 0:
            self.password = list(self.password)
            self.password[3:] = '************'
            self.password = "".join(self.password)

        self.output = f" | {self.sid:3} | {self.bname:18} | {self.mandant:<10} | " \
                    + f"{self.type:22} | {self.password:<18} | {self.hash_type:<20} | " \
                    + f"{self.locked:22} | {self.expired:19} | {self.login_attempts:23} | {', '.join(self.tcode):45} |"
        print(self.output)


    def printAttributes(self):
        """Print all attributes (useful for debug)"""
        print()
        print(bcolors.BLUE)
        print(self.sid)
        print(self.mandant)
        print(self.bname)
        print(self.type)
        print(self.bcode)
        print(self.passcode)
        print(self.x_issha)
        print(self.password)
        print(bcolors.ENDC)


def open_USR02(USR02_manager, USR02_file, mode="Standard"):
    """Parse USR02 file according to the SE16 or SE17 mode"""
    # USR02 with SE17
    if mode == "SE17":
        log_info(f"Mode SE17 enabled for {USR02_file}")
        use_mode_SE17(USR02_manager, USR02_file)
    elif mode == "CSV":
        log_info(f"Mode CSV enabled for {USR02_file}")
        use_mode_CSV(USR02_manager, USR02_file)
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
                data = row.split(SEPARATOR)
                parse_USR02(USR02_manager, data)
                    

def use_mode_SE17(USR02_manager, USR02_file):
    """SE17 Mode"""
    completed_chunk = False
    with open(USR02_file, "rb") as fd:
        # Skip header
        for _ in range(SE17_HEADER_LINES):
            next(fd)
        for chunk, completed_chunk in read_chunks(fd, SEPARATOR):
            if not chunk:
                break
            if completed_chunk:
                parse_USR02(USR02_manager, chunk, mode="SE17")


def use_mode_CSV(USR02_manager, USR02_file):
    """CSV Mode | comma delimited"""
    with open(USR02_file, "rb") as fd:
        # Skip header
        for _ in range(CSV_HEADER_LINES):
            next(fd)
        for line in fd:
            row = line.strip()
            data = row.split(b";")
            parse_USR02(USR02_manager, data, mode="CSV")


def read_chunks(fd, SEPARATOR):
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


def parse_USR02(USR02_manager, data, mode="SE16"):
    """Parse usr02 entries and add them to the manager"""
    entry = USR02(mode)
    entry.sid = SID
    entry.bname = repr(data[entry.NF_bname].decode())[1:-1].strip()
    entry.bcode = data[entry.NF_bcode].decode().strip()
    entry.passcode = data[entry.NF_passcode].decode().strip()
    entry.x_issha = data[entry.NF_x_issha].decode().strip()
    entry.login_attempts = data[entry.NF_login_attempts].decode()
    entry.mdp_initial = str(data[entry.NF_mdp_initial].decode()).strip()
    entry.last_conn = entry.convert_to_date(str(data[entry.NF_last_conn].decode()).strip())
    entry.mdp_history = str(data[entry.NF_mdp_history].decode()).strip()
    entry.mdp_status = str(data[entry.NF_mdp_status].decode()).strip()
    entry.start_validity= entry.convert_to_date(str(data[entry.NF_start_validity].decode()).strip())
    entry.parse_mandant(data[entry.NF_mandant].strip())
    entry.parse_type(data[entry.NF_type].strip())
    entry.is_expired(data[entry.NF_expired].decode().strip())
    entry.is_locked(data[entry.NF_locked].decode().strip(), data[entry.NF_date_locked].decode())
    entry.is_login_attempts(data[entry.NF_login_attempts].decode().strip())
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
    if (not(args.mode == "se17") and not(args.mandant)):
        errors.append("Mandant required")

    ## Mandant format
    elif not(args.mode == "se17") and args.mandant > 999:
        errors.append("Mandant error format, expected 000-999")

    ## USR02 file exists
    if args.usr02_file and not(Path(args.usr02_file).is_file()):
        errors.append("USR02 file does not exist")

    ## Potfile exists
    if args.potfile and not(Path(args.potfile).is_file()):
        errors.append(f"{args.potfile} Potfile does not exist")

    ## SUIM FILES EXIST
    if args.suim_file:
        for file in args.suim_file:
            if not(Path(file).is_file()):
                errors.append(f"SUIM {file} does not exist")
    
    ## pwned-only without potfile provided
    if args.pwned_only and not(args.potfile):
        errors.append("--pwned-only requires to provide a potfile")

    ## hash wordlist without potfile provided
    if args.export_hash_wordlist and not(args.potfile):
        errors.append("--export-hash-wordlist requires to provide a potfile")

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
    parser.add_argument('--usr02-file', required=True, help='USR02 file exported via SE16,SE17,CSV (unconverted format)')
    parser.add_argument('--mode', required=True, help='USR02 export mode [SE16, SE17 (unconverted format), CSV (separator ;)]')
    parser.add_argument('--suim_file', action='append', help='Give suim file[s] (unconverted format)')
    parser.add_argument('--hashcat-output', action="store_true", help='Export hash output for hashcat: <SID>-USR02-HASHCAT.<TYPE>')
    parser.add_argument('--john-output', action="store_true", help='Export hash output for john the ripper: <SID>-USR02-JOHN.<TYPE>')
    parser.add_argument('--potfile', help='Give potfile to identify compromised users')
    parser.add_argument('--pwned-only', action='store_true', help='Show compromised users only')
    parser.add_argument('--active-only', action='store_true', help='Show only active users (not expired or locked)')
    parser.add_argument('--dialog-only', action='store_true', help='Show Dialog users only')
    parser.add_argument('--hide-pwd', action='store_true', help='Hide passwords')
    parser.add_argument('--export-hash-wordlist', action='store_true', help='Export hash wordlist')
    parser.add_argument('--export-output', action='store_true', help='Export data to an excel file')

    args = parser.parse_args()
    validate_args(args, parser)

    return args


def main():
    """Main program"""
    global SID
    args = usage()
    SID = args.sid

    config = {
        'sid': SID,
        'mode': args.mode,
        'mandant': args.mandant if args.mandant else None,
        'show_active_only': args.active_only,
        'show_dialog_only': args.dialog_only,
        'show_pwned_only': args.pwned_only,
        'hide_passwd': args.hide_pwd,
    }

    usr02_manager = USR02_manager(config['sid'])

    open_USR02(usr02_manager, args.usr02_file, config['mode'])

    # Generate HASHCAT output
    if args.hashcat_output:
        usr02_manager.export_hash_format("HASHCAT")

    # Generate JOHN output
    if args.john_output:
        usr02_manager.export_hash_format("JOHN")

    if args.potfile:
        usr02_manager.parse_potfile(args.potfile)

    if args.export_hash_wordlist:
        usr02_manager.export_hash_wordlist()

    if args.suim_file:
        for file in args.suim_file:
            usr02_manager.test_suim_modes(file)

    if args.export_output:
        usr02_manager.export_to_excel()
        sys.exit(0)

    usr02_manager.print_all(config['show_active_only'], config['show_dialog_only'], config['show_pwned_only'], config['hide_passwd'])    

main()

