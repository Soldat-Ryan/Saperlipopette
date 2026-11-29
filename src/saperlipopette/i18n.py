"""Report translations (EN/FR). Keys are stable; deep technical strings (CODVN codes, login/* names,
per-account reasons) stay in English on purpose. Use t(lang, key) for labels and the *_BLOCK helpers
for the large static HTML sections. Findings carry their title/note already translated (see findings)."""

from __future__ import annotations

import re

LANGS = ("en", "fr")


def norm_lang(lang: str | None) -> str:
    code = (lang or "en").strip().lower()[:2]
    return code if code in LANGS else "en"


UI: dict[str, dict[str, str]] = {
    "en": {
        "subtitle": "SAP USR02 analysis",
        "generated": "Generated",
        "offline": "offline report",
        "big_dataset": "large dataset — the Excel report may open faster",
        # nav
        "nav.overview": "Overview",
        "nav.hashes": "Hashes",
        "nav.policy": "Policy",
        "nav.findings": "Findings",
        "nav.accounts": "Accounts",
        "nav.data": "Data",
        "nav.legend": "Legend",
        # cards
        "card.accounts": "Accounts",
        "card.cracked": "Cracked",
        "card.exploitable": "Exploitable",
        "card.compromised_critical": "Compromised + critical",
        "card.findings": "Findings",
        "card.new_since": "New cracks since",
        # overview / charts
        "ov.overview": "Overview",
        "ov.status_per_system": "Accounts by status, per system",
        "ov.all_systems": "All systems",
        "ov.scope_overall": "Overall",
        "ov.of_system": "of system",
        "readout.hint": "Hover a status in the legend to highlight it; hover a slice or bar for its figures.",
        # hashes
        "hashes.title": "Password hashes held",
        "hashes.intro": "Accounts grouped by the exact set of current password hashes they hold "
        "(history excluded), per system and overall. A legacy-only account is a prime "
        "cracking target.",
        "hashes.no_hash": "No hash means USR02 holds no BCODE/PASSCODE/PWDSALTEDHASH for the account: "
        "usually SSO / SNC / certificate-only logon, a password never set or cleared, "
        "or a purely technical account. It cannot be cracked — but confirm it cannot "
        "still log on another way.",
        "hashes.col_held": "Hashes held",
        "hashes.col_accounts": "Accounts",
        "hashes.all_accounts": "All accounts",
        # passwords
        "pw.title": "Password reuse & most common passwords",
        "pw.intro": "{cracked} cracked account(s) use {unique} distinct password(s); {reused} account(s) "
        "share a password with at least one other (shared ones highlighted)",
        "pw.see_finding": "see the reused-passwords finding",
        "pw.col_rank": "#",
        "pw.col_password": "Password",
        "pw.col_accounts": "Accounts",
        "pw.col_logins": "Logins",
        "pw.more": "more",
        # policy
        "policy.title": "Password policy",
        "policy.intro": "Password policy is set per instance (SID) via login/* profile parameters, not "
        "per client. Weak settings are flagged and also listed under Findings.",
        "policy.instance_params": "{sid} — instance parameters",
        "policy.col_parameter": "Parameter",
        "policy.col_value": "Value",
        "policy.col_assessment": "Assessment",
        "policy.weak": "weak",
        "policy.ok": "ok",
        "policy.no_params": "No password-policy parameters imported. Run report RSPARAM (or RSPFPAR) in "
        "SA38 — or read the values in RZ11 — export the list, then import it with "
        "<code>saperlipopette import params &lt;file&gt; --sid SID</code>.",
        "policy.secpol_title": "Per-user security policies (USR02.SECURITY_POLICY)",
        "policy.secpol_note": "Read from the SECURITY_POLICY column of the USR02 export. These accounts "
        "carry an individual security policy (NetWeaver 7.31+) that can override the "
        "instance parameters above — evaluate them against their own policy, not the "
        "global one. Each policy’s actual rules live in transaction SECPOL (tables "
        "SECPOL / SECPOLATTR), not in USR02.",
        "policy.secpol_policy": "Policy",
        "policy.secpol_accounts": "Accounts",
        "policy.secpol_none": "No account carries an individual SECURITY_POLICY.",
        # findings
        "findings.title": "Findings",
        "findings.none": "No finding.",
        "findings.problem_types": "Problem types:",
        "findings.col_system": "System",
        "findings.col_account": "Account",
        "findings.col_detail": "Detail",
        "findings.col_age": "Age",
        "findings.showing": "… showing {shown} of {count}",
        "findings.owasp": "OWASP SAP Pentest Playbook —",
        # accounts
        "accounts.title": "Accounts",
        "accounts.intro": "Click a login to copy it, or ⧉ to copy the CLI command that shows that account.",
        "accounts.system_client": "{sid} / client {mandt} — {n} accounts",
        "accounts.filter": "Filter by login...",
        "accounts.all_statuses": "All statuses",
        "accounts.new": "NEW",
    },
    "fr": {
        "subtitle": "Analyse SAP USR02",
        "generated": "Généré le",
        "offline": "rapport hors-ligne",
        "big_dataset": "volume important — le rapport Excel s’ouvrira peut-être plus vite",
        "nav.overview": "Vue d’ensemble",
        "nav.hashes": "Hashs",
        "nav.policy": "Politique",
        "nav.findings": "Constats",
        "nav.accounts": "Comptes",
        "nav.data": "Données",
        "nav.legend": "Légende",
        "card.accounts": "Comptes",
        "card.cracked": "Cassés",
        "card.exploitable": "Exploitables",
        "card.compromised_critical": "Compromis + critiques",
        "card.findings": "Constats",
        "card.new_since": "Nouveaux cassés depuis le",
        "ov.overview": "Vue d’ensemble",
        "ov.status_per_system": "Comptes par statut, par mandant",
        "ov.all_systems": "Global",
        "ov.scope_overall": "Global",
        "ov.of_system": "du système",
        "readout.hint": "Survolez un statut dans la légende pour le mettre en avant ; survolez une part "
        "ou un segment pour ses chiffres.",
        "hashes.title": "Hashs de mot de passe présents",
        "hashes.intro": "Comptes regroupés par l’ensemble exact de hashs de mot de passe actuels qu’ils "
        "détiennent (historique exclu), par mandant et au global. Un compte ne détenant "
        "qu’un hash legacy est une cible de cassage prioritaire.",
        "hashes.no_hash": "« No hash » signifie que USR02 ne contient aucun BCODE/PASSCODE/PWDSALTEDHASH "
        "pour le compte : généralement connexion SSO / SNC / par certificat uniquement, "
        "mot de passe jamais défini ou effacé, ou compte purement technique. Il n’est pas "
        "cassable — mais vérifiez qu’il ne peut pas se connecter autrement.",
        "hashes.col_held": "Hashs détenus",
        "hashes.col_accounts": "Comptes",
        "hashes.all_accounts": "Tous les comptes",
        "pw.title": "Réutilisation et mots de passe les plus courants",
        "pw.intro": "{cracked} compte(s) cassé(s) utilisent {unique} mot(s) de passe distinct(s) ; "
        "{reused} compte(s) partagent un mot de passe avec au moins un autre (partagés surlignés)",
        "pw.see_finding": "voir le constat « mots de passe réutilisés »",
        "pw.col_rank": "#",
        "pw.col_password": "Mot de passe",
        "pw.col_accounts": "Comptes",
        "pw.col_logins": "Logins",
        "pw.more": "de plus",
        "policy.title": "Politique de mots de passe",
        "policy.intro": "La politique de mot de passe est définie par instance (SID) via les paramètres "
        "de profil login/*, pas par mandant. Les réglages faibles sont signalés et repris "
        "dans les Constats.",
        "policy.instance_params": "{sid} — paramètres d’instance",
        "policy.col_parameter": "Paramètre",
        "policy.col_value": "Valeur",
        "policy.col_assessment": "Évaluation",
        "policy.weak": "faible",
        "policy.ok": "ok",
        "policy.no_params": "Aucun paramètre de politique importé. Lancez le report RSPARAM (ou RSPFPAR) "
        "dans SA38 — ou lisez les valeurs dans RZ11 — exportez la liste, puis importez-la "
        "avec <code>saperlipopette import params &lt;fichier&gt; --sid SID</code>.",
        "policy.secpol_title": "Politiques de sécurité par compte (USR02.SECURITY_POLICY)",
        "policy.secpol_note": "Lu depuis la colonne SECURITY_POLICY de l’export USR02. Ces comptes portent "
        "une politique de sécurité individuelle (NetWeaver 7.31+) qui peut surcharger "
        "les paramètres d’instance ci-dessus — évaluez-les selon leur propre politique, "
        "pas la globale. Les règles réelles de chaque politique sont dans la transaction "
        "SECPOL (tables SECPOL / SECPOLATTR), pas dans USR02.",
        "policy.secpol_policy": "Politique",
        "policy.secpol_accounts": "Comptes",
        "policy.secpol_none": "Aucun compte ne porte de SECURITY_POLICY individuelle.",
        "findings.title": "Constats",
        "findings.none": "Aucun constat.",
        "findings.problem_types": "Types de problème :",
        "findings.col_system": "Système",
        "findings.col_account": "Compte",
        "findings.col_detail": "Détail",
        "findings.col_age": "Ancienneté",
        "findings.showing": "… {shown} affichés sur {count}",
        "findings.owasp": "OWASP SAP Pentest Playbook —",
        "accounts.title": "Comptes",
        "accounts.intro": "Cliquez un login pour le copier, ou ⧉ pour copier la commande CLI qui affiche "
        "ce compte.",
        "accounts.system_client": "{sid} / mandant {mandt} — {n} comptes",
        "accounts.filter": "Filtrer par login...",
        "accounts.all_statuses": "Tous les statuts",
        "accounts.new": "NOUVEAU",
    },
}

# Display labels for the detail columns (internal names stay English; this is display only).
COL_LABELS = {
    "fr": {
        "SID": "SID",
        "Client": "Mandant",
        "BNAME": "BNAME",
        "Type": "Type",
        "Status": "Statut",
        "Score": "Score",
        "Exploitable": "Exploitable",
        "Password": "Mot de passe",
        "CODVN": "CODVN",
        "Reference hash": "Hash de référence",
        "Critical TCODES": "TCODES critiques",
        "Lock": "Verrou",
        "Validity": "Validité",
        "Last logon": "Dernière connexion",
        "Reason": "Raison",
        "Cracked": "Cassé le",
        "New": "Nouveau",
    }
}

# Finding title/note translations, keyed by finding key. English comes from findings.py.
FINDINGS_FR = {
    "data_anomalies": (
        "Comptes avec des anomalies de données",
        "Valeurs USR02 mal formées ou incohérentes - possible écriture directe en base ou export cassé.",
    ),
    "default_password_in_use": (
        "Comptes utilisant encore un mot de passe par défaut connu",
        "Vérification hors-ligne contre les mots de passe par défaut publiés par SAP "
        "(BCODE/PASSCODE/PWDSALTEDHASH) ; utilisable immédiatement.",
    ),
    "compromised_critical": (
        "Comptes compromis détenant des transactions critiques",
        "Indicateur d’impact / de priorisation : ces comptes compromis peuvent lancer des transactions "
        "critiques (rayon d’impact maximal). La remédiation de base — réinitialiser tous les mots de passe "
        "et durcir la politique — s’applique à tous les comptes, pas uniquement à ceux-ci.",
    ),
    "default_accounts": ("Comptes standard SAP actifs ou cassés", ""),
    "weak_codvn": (
        "Comptes utilisant encore un hash de référence BCODE/PASSCODE",
        "login/password_downwards_compatibility maintient les hashs faibles cassables.",
    ),
    "legacy_only_hash": ("Comptes n’ayant qu’un hash legacy BCODE/PASSCODE", None),  # note built dynamically
    "reused_passwords": ("Mots de passe réutilisés entre comptes", ""),
    "inactive": (None, ""),  # title built dynamically (contains N days)
    "never_logged_on": ("Comptes utilisables ne s’étant jamais connectés", ""),
    "lookalike": ("Comptes au nom ressemblant (usurpation possible)", ""),
    "corrupted_names": ("Noms de compte corrompus (caractères de contrôle)", ""),
    "policy_unusable": (
        "Comptes possiblement inutilisables selon la politique de mot de passe",
        "Possibilité uniquement — dépend de la version du noyau et du re-hachage à la connexion ; à vérifier "
        "avant de s’y fier.",
    ),
    "weak_password_policy": (
        "Paramètres de politique de mot de passe faibles",
        "Lacunes de durcissement dans les paramètres de profil login/* importés (voir la section Politique).",
    ),
}


def t(lang: str, key: str, **kw: object) -> str:
    lang = norm_lang(lang)
    s = UI.get(lang, UI["en"]).get(key) or UI["en"].get(key, key)
    return s.format(**kw) if kw else s


def col_label(lang: str, name: str) -> str:
    return COL_LABELS.get(norm_lang(lang), {}).get(name, name)


VALUES_FR = {
    "cracked": "cassé",
    "not cracked": "non cassé",
    "disabled": "désactivé",
    "partial": "partiel",
    "to_crack": "à casser",
    "password_disabled": "mot de passe désactivé",
    "no hash": "pas de hash",
    "locked": "verrouillé",
    "unlocked": "déverrouillé",
    "valid": "valide",
    "expired": "expiré",
    "not yet valid": "pas encore valide",
}
EXCEL = {
    "en": {"client": "client", "imported": "imported", "new_since": "new since"},
    "fr": {"client": "mandant", "imported": "importé le", "new_since": "nouveau depuis le"},
}


def value_label(lang: str, value: str) -> str:
    return VALUES_FR.get(value, value) if norm_lang(lang) == "fr" else value


REASONS_FR = {
    "legacy BCODE/PASSCODE still accepted at logon": "BCODE/PASSCODE legacy encore acceptés à la connexion",
    "minimum password length below 8": "longueur minimale de mot de passe inférieure à 8",
    "passwords never expire": "les mots de passe n’expirent jamais",
    "SAP* emergency-user fallback not disabled": "repli sur l’utilisateur d’urgence SAP* non désactivé",
    "no automatic lock after repeated failed logons": "pas de verrouillage automatique après échecs répétés",
}


def reason_label(lang: str, reason: str) -> str:
    return REASONS_FR.get(reason, reason) if norm_lang(lang) == "fr" else reason


ACCOUNT_REASONS_FR = {
    "password logon disabled (CODVN X)": "connexion par mot de passe désactivée (CODVN X)",
    "reference user": "utilisateur de référence",
    "password not known": "mot de passe inconnu",
    "expired": "expiré",
    "not yet valid": "pas encore valide",
}
LOCK_BITS_FR = {
    "SAP BC": "SAP BC",
    "admin (global/CUA)": "admin (global/CUA)",
    "admin (local)": "admin (local)",
    "failed logons": "échecs de connexion",
}
_LOCK_RE = re.compile(r"^locked \((\d+): (.*)\)$")


def account_reason(lang: str, reason: str) -> str:
    """Translate one per-account reason component (lock label, validity, CODVN X, etc.)."""
    if norm_lang(lang) != "fr":
        return reason
    if reason in ACCOUNT_REASONS_FR:
        return ACCOUNT_REASONS_FR[reason]
    m = _LOCK_RE.match(reason)
    if m:
        uflag, parts = m.group(1), m.group(2)
        fr = [
            p.replace("unknown bits ", "bits inconnus ")
            if p.startswith("unknown bits ")
            else LOCK_BITS_FR.get(p, p)
            for p in parts.split(", ")
        ]
        return f"verrouillé ({uflag} : {', '.join(fr)})"
    return reason


ANOMALY_FR = {
    "leading space": "espace en tête",
    "inner space": "espace interne",
    "unicode space": "espace unicode",
    "control chars": "caractères de contrôle",
    "invisible chars": "caractères invisibles",
    "lowercase": "minuscules",
    "non-ASCII": "non-ASCII",
    "homoglyph": "homoglyphe",
    "invalid value": "valeur invalide",
    "malformed": "mal formé",
    "after GLTGB (never valid)": "postérieur à GLTGB (jamais valide)",
}
_ANOMALY_PREFIX_FR = {
    "unknown code version ": "version de code inconnue ",
    "unknown user type ": "type d’utilisateur inconnu ",
    "unknown lock bits ": "bits de verrou inconnus ",
    "inconsistent lock value ": "valeur de verrou incohérente ",
}


def anomaly_label(lang: str, anomaly: str) -> str:
    """Translate one field-anomaly string ("FIELD: reason"); the field name stays as-is."""
    if norm_lang(lang) != "fr":
        return anomaly
    field, sep, rest = anomaly.partition(": ")
    if not sep:
        return anomaly
    if rest in ANOMALY_FR:
        return f"{field}: {ANOMALY_FR[rest]}"
    for en, fr in _ANOMALY_PREFIX_FR.items():
        if rest.startswith(en):
            return f"{field}: {fr}{rest[len(en) :]}"
    return anomaly


def xl(lang: str, key: str) -> str:
    return EXCEL.get(norm_lang(lang), EXCEL["en"]).get(key, key)
