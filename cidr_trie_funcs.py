"""مولّد تلقائياً — مكتبة cidr_trie لـ APL.

مكتبة cidr_trie للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية cidr_trie، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

CIDR_TRIE_FUNCS = {
    "سيدر_تري_باتريسيا_تري": "cidr_trie.PatriciaTrie",
    "سيدر_تري_باتريسيا_تري_أدرج": "cidr_trie.PatriciaTrie.insert",
    "سيدر_تري_باتريسيا_تري_ترافيرس": "cidr_trie.PatriciaTrie.traverse",
    "سيدر_تري_باتريسيا_تري_ترافيرس_بريوردير": "cidr_trie.PatriciaTrie.traverse_preorder",
    "سيدر_تري_باتريسيا_تري_ترافيرس_بريوردير_فروم_نود": "cidr_trie.PatriciaTrie.traverse_preorder_from_node",
    "سيدر_تري_باتريسيا_تري_ترافيرس_فروم_نود": "cidr_trie.PatriciaTrie.traverse_from_node",
    "سيدر_تري_باتريسيا_تري_ترافيرس_ينوردير": "cidr_trie.PatriciaTrie.traverse_inorder",
    "سيدر_تري_باتريسيا_تري_ترافيرس_ينوردير_فروم_نود": "cidr_trie.PatriciaTrie.traverse_inorder_from_node",
    "سيدر_تري_باتريسيا_تري_تشيك_قيمة_يكسيستس": "cidr_trie.PatriciaTrie.check_value_exists",
    "سيدر_تري_باتريسيا_تري_جد": "cidr_trie.PatriciaTrie.find",
    "سيدر_تري_باتريسيا_تري_جد_كل": "cidr_trie.PatriciaTrie.find_all",
    "سيدر_تري_باتريسيا_تري_فاليدات_يب_نوع_فور_تري": "cidr_trie.PatriciaTrie.validate_ip_type_for_trie",
    "سيدر_تري_باتريسيا_نود": "cidr_trie.PatriciaNode",
    "سيدر_تري_باتريسيا_نود_جلب_تشيلد_قيم": "cidr_trie.PatriciaNode.get_child_values",
    "سيدر_تري_باتريسيا_نود_جلب_قيم": "cidr_trie.PatriciaNode.get_values",
    "سيدر_تري_بيتس_وتيل_بيت_نوت": "cidr_trie.bits_util.bit_not",
    "سيدر_تري_بيتس_وتيل_فس": "cidr_trie.bits_util.ffs",
    "سيدر_تري_بيتس_وتيل_فلس": "cidr_trie.bits_util.fls",
    "سيدر_تري_بيتس_وتيل_هل_ضبط": "cidr_trie.bits_util.is_set",
    "سيدر_تري_سيدر_وتيل_الأطول_كومون_بريفيكس_طول": "cidr_trie.cidr_util.longest_common_prefix_length",
    "سيدر_تري_سيدر_وتيل_جلب_سوبنيت_ماسك": "cidr_trie.cidr_util.get_subnet_mask",
    "سيدر_تري_سيدر_وتيل_سيدر_اتوي": "cidr_trie.cidr_util.cidr_atoi",
    "سيدر_تري_سيدر_وتيل_هل_ف_6": "cidr_trie.cidr_util.is_v6",
    "سيدر_تري_سيدر_وتيل_يب_اتوي": "cidr_trie.cidr_util.ip_atoi",
    "سيدر_تري_سيدر_وتيل_يب_يتو": "cidr_trie.cidr_util.ip_itoa",
}

CIDR_TRIE_CONSTS = {
}

IMPORT_MODULES = ['cidr_trie', 'cidr_trie.bits_util', 'cidr_trie.cidr_util']
IMPORT_CHECK = r"(?<![\w.])(?:cidr_trie)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

CIDR_TRIE_HELP = [
    "# cidr_trie - مكتبة cidr_trie للغة APL",
]

_CIDR_TRIE_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _cidr_trie_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in CIDR_TRIE_CONSTS:
        return CIDR_TRIE_CONSTS[word]
    if word in CIDR_TRIE_FUNCS:
        return CIDR_TRIE_FUNCS[word] + (open_paren or "")
    return match.group(0)


def CIDR_TRIE_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _CIDR_TRIE_TOKEN.sub(_cidr_trie_replace, text)
