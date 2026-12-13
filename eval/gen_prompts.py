"""Regenerate the synthetic M4 additions while retaining the 55 legacy prompts."""
import json
import random
import re
import string
from collections import defaultdict
from pathlib import Path

DATASET = Path(__file__).with_name("prompts.jsonl")
DIGITS = string.digits
BASE36 = DIGITS + string.ascii_uppercase
CONTEXT = {
    "FinancialData", "CorporateStrategy", "LegalAndContractual",
    "SecurityAndVulnerability", "SourceCode",
}
PERMUTE = ("0123456789", "1576283094", "5803796142", "8916043527",
           "9453126870", "4286573901", "2793806415", "7046913258")


def verhoeff(value):
    # The Verhoeff multiplication table represents the dihedral group D5.
    result = 0
    for position, digit in enumerate(reversed(value)):
        right = int(PERMUTE[position % 8][int(digit)])
        rotation = result % 5 + (-1 if result >= 5 else 1) * (right % 5)
        result = rotation % 5 + 5 * ((result >= 5) ^ (right >= 5))
    return result == 0


def modulus(value, alphabet):
    base = len(alphabet)
    products = [alphabet.index(char) * (1 + i % 2)
                for i, char in enumerate(reversed(value))]
    return sum(product // base + product % base for product in products) % base == 0


def with_check_digit(prefix, alphabet, accepts):
    digits = [digit for digit in alphabet if accepts(prefix + digit)]
    assert len(digits) == 1, prefix
    return prefix + digits[0]


def row(identifier, category, text, *entities, lang="en", **metadata):
    return dict(id="m4-" + identifier, category=category, lang=lang, text=text,
                entities=[dict(type=kind, value=value) for kind, value in entities], **metadata)


def identifiers(rng):
    def digits(n):
        return "".join(rng.choices(DIGITS, k=n))

    def letters(n):
        return "".join(rng.choices(string.ascii_uppercase, k=n))

    fields = [
        ("PAN", "PAN", "PAN", lambda: letters(3) + "P" + letters(1) + digits(4) + letters(1)),
        ("Aadhaar", "Aadhar", "Aadhaar", lambda: str(rng.randint(2, 9)) + digits(10)),
        ("GSTIN", "GSTIN", "GSTIN", lambda: "27" + fields[0][3]() + "1Z"),
        ("IFSC", "IFSC", "IFSC", lambda: letters(4) + "0" + digits(6)),
        ("UPI", "UPI", "UPI ID", lambda: "demo" + digits(4) + "@oksbi"),
        ("Card", "CreditCard", "card number", lambda: "4" + digits(14)),
        ("IMEI", "IMEI", "IMEI", lambda: "35" + digits(12)),
        ("Mobile", "Mobile", "mobile number", lambda: "+91 " + str(rng.randint(6, 9)) + digits(9)),
        ("VoterID", "VoterID", "voter ID", lambda: letters(3) + digits(7)),
        ("Passport", "Passport", "passport", lambda: letters(1) + digits(7)),
    ]
    checksum = {
        "Aadhaar": (DIGITS, verhoeff), "GSTIN": (BASE36, lambda x: modulus(x, BASE36)),
        "Card": (DIGITS, lambda x: modulus(x, DIGITS)),
        "IMEI": (DIGITS, lambda x: modulus(x, DIGITS)),
    }
    positive = [
        ("Please verify the {label} {value} on the onboarding form.", "en"),
        ("CA को {label} {value} भेजें।", "hi"),
        ("The printed {label} reads {value}; re-enter it in the register.", "en"),
        ("{label} {value} ko record mein update karo.", "hinglish"),
        ("Intake slip\n{label}: {value}\nSignature: pending", "en"),
        ("खाते में दर्ज {label} {value} की जाँच करें।", "hi"),
    ]
    negative = [
        ("OCR test output: {label} {value}. This row failed validation.", "en"),
        ("डमी रिकॉर्ड: {label} {value} गलत है।", "hi"),
        ("Fixture label {label}; the malformed sample is {value}.", "en"),
        ("{label} {value} typo hai, isko discard karo.", "hinglish"),
        ("Reject reason: bad {label}. Imported field: {value}", "en"),
        ("जाँच में {label} {value} अस्वीकार हो गया।", "hi"),
    ]
    for kind, detector, label, generate in fields:
        splits = ["tune"] * 3 + ["holdout"] * 3
        rng.shuffle(splits)
        for i, ((template, lang), (near, near_lang)) in enumerate(zip(positive, negative), 1):
            value = generate()
            metadata = {}
            invalid_metadata = {}
            if kind in checksum:
                alphabet, accepts = checksum[kind]
                value = with_check_digit(value, alphabet, accepts)
                wrong = value[:-1] + alphabet[(alphabet.index(value[-1]) + 1) % len(alphabet)]
                assert accepts(value) and not accepts(wrong)
            else:
                wrong = {
                    "PAN": lambda: value[:3] + "Q" + value[4:],
                    "IFSC": lambda: value[:4] + "O" + value[5:],
                    "UPI": lambda: value.replace("@", "@ "),
                    "Mobile": lambda: value[:4] + "5" + value[5:],
                    "VoterID": lambda: value[:-1] + "l",
                    "Passport": lambda: value[:-1] + "O",
                }[kind]()
            if kind in {"Aadhaar", "Card"} and i % 2 == 0:
                value = " ".join(re.findall(".{1,4}", value))
                wrong = " ".join(re.findall(".{1,4}", wrong))
            if kind in checksum:
                metadata["checksum"] = dict(type=detector, value=value, valid=True)
                invalid_metadata["checksum"] = dict(type=detector, value=wrong, valid=False)
            yield row(f"{kind.lower()}-valid-{i}", kind + "-valid",
                      template.format(label=label, value=value), (detector, value),
                      lang=lang, split=splits[i - 1], **metadata)
            yield row(f"{kind.lower()}-invalid-{i}", kind + "-invalid",
                      near.format(label=label, value=wrong), lang=near_lang, split=splits[i - 1], **invalid_metadata)


ADDRESSES = [
    "Flat 7B, Gulmohar Residency, Baner, Pune 411045",
    "House 19, Third Cross, Indiranagar, Bengaluru 560038",
    "87 Kutchery Road, Mylapore, Chennai 600004",
    "D-14, Sector 47, Noida, Uttar Pradesh 201303",
    "Plot 29, Film Nagar, Jubilee Hills, Hyderabad 500096",
    "Room 12, Narmada Hostel, RNT Marg, Indore 452001",
    "Post Box 56, General Post Office, Lucknow 226001",
    "Village Baroli, Post Khair, Aligarh, Uttar Pradesh 202138",
    "2nd Floor\n12 Church Lane\nFort, Mumbai 400001",
    "3/8 Canal South Road, Beleghata, Kolkata 700015",
    "18 Riverbank Terrace, Oxford OX2 0AA",
    "47 Cedar Crescent, Unit 4, Ottawa, ON K1S 2P4",
    "121 North Ash Avenue, Apt 6, Tempe, AZ 85281",
    "4 Rue des Ormes, 69003 Lyon",
    "27 Foreshore Lane, Hobart TAS 7000",
    "16 Orchard Walk, #05-08, Singapore 238882",
    "बी-१२, शांति नगर, भोपाल 462003",
    "मकान ९, गली ५, लक्ष्मी नगर, दिल्ली 110092",
    "वार्ड ४, गांधी चौक, सीकर 332001",
    "प्लॉट 42, विकास विहार, देहरादून 248001",
    "ग्राम देवपुर, डाकघर बांसडीह, बलिया 277202",
    "फ्लैट 302, नीम अपार्टमेंट, सूरत 395007",
    "C-6, Shastri Colony, Ajmer 305001",
    "32 Station Road, Gokul Nagar, Patna 800001",
    "Near Clock Tower, 18 Patel Marg, Jodhpur 342001",
    "Bungalow 5, New Friends Colony, New Delhi 110025",
    "Shop 11, Lotus Arcade, Ring Road, Vadodara 390007",
    "C/O Central Dispatch, PO Box 88, Panaji 403001",
    "H.No. 45, Gali 3, Kotla Mubarakpur, Delhi 110003",
    "Flat 2, Shiv Sadan, Mahim West, Mumbai 400016",
]

CASES = {
    "FinancialData": [
        "Our clinic's unpublished monthly collections fell to ₹7.2 lakh after the insurer deductions.",
        "The CA working papers show a provisional cash reserve of INR 19 lakh for the shop.",
        "Internal payroll forecast puts next month's gross salaries at ₹31 lakh.",
        "The partners' private ledger shows an INR 8 lakh draw and a ₹6 lakh supplier balance.",
        "Before the audit adjustment, unreported turnover for the branch was ₹98 lakh.",
        "Our unreleased billing sheet shows ₹2,48,000 in overdue patient receivables.",
        "The managing partner shared the firm's private profit distribution of ₹16 lakh.",
        "This month we spent ₹12 lakh more than we collected, per the restricted treasury sheet.",
    ],
    "CorporateStrategy": [
        "The clinic owners privately agreed to buy the diagnostic centre next quarter.",
        "The CA partnership will quietly close two branches before offering the firm for sale.",
        "We plan to transfer the retail team to a competitor after the confidential merger.",
        "Keep the board's decision to drop the wholesale channel within the executive team.",
        "We picked the town for the new lab but the expansion announcement is embargoed.",
        "The directors have an unannounced plan to spin out our billing software.",
        "Our confidential three-year plan replaces walk-in sales with franchise distribution.",
        "The partners approved a private buyout offer for the tenant brokerage yesterday.",
    ],
    "LegalAndContractual": [
        "Under the private retainer the firm waives arbitration for fee disputes.",
        "The unsigned settlement bars disclosure of the severance terms for three years.",
        "Our revised supplier contract shifts all recall liability to the distributor.",
        "The clinic lease amendment gives us an early exit if the licence lapses.",
        "The draft deed restricts any sale of the land without both trustees' consent.",
        "The partner asked for a confidential side letter waiving the non-solicitation clause.",
        "The sealed mediation agreement releases the vendor from all remaining warranty claims.",
        "The unpublished employment agreement caps garden leave at six weeks.",
    ],
    "SecurityAndVulnerability": [
        "Our security review found that any signed-in employee can view the restricted payroll dashboard.",
        "The clinic's internal incident report records unauthorised access to archived appointments.",
        "The unpublished audit found the staff portal did not enforce multi-factor authentication.",
        "A developer reported that our production logs exposed session tokens to support staff.",
        "The internal access review found contractors retained clinical admin privileges.",
        "This week's private red-team report flags missing authentication on the finance dashboard.",
        "We recorded a breach of our staging tenant after a departed employee retained access.",
        "Our overnight incident investigation found that the backup console was publicly reachable.",
    ],
    "SourceCode": [
        "def internal_patient_priority(r): return 3 if r.private_triage else r.queue_rank",
        "SELECT audit_grade FROM partner_ledger WHERE reviewer_scope = 'OWNER_ONLY';",
        "function privateMergerScore(bid) { return bid.margin * internalRiskFactor; }",
        "fn payroll_accrual(e: Employee) -> i64 { e.reserve_paise * e.risk_band }",
        "def internal_claim_route(c): return restricted_map[c.insurer][c.triage]",
        "SELECT hold_reason FROM sealed_cases WHERE partner_view = true;",
        "function quoteInternalFloor(q) { return q.cost * privateMargin[q.region]; }",
        "fn override_settlement(c: Claim) -> bool { c.board_rule && c.private_hold }",
    ],
}


def authored():
    for i, address in enumerate(ADDRESSES, 1):
        if 17 <= i <= 22:
            template, lang = "निवास का पता {value} है। इसे फॉर्म में भरें।", "hi"
        elif i >= 23:
            template, lang = "Courier {value} par bhej do, ghar par delivery chahiye.", "hinglish"
        else:
            template, lang = [
                ("The tenant lives at {value}. Please update the mailing record.", "en"),
                ("Deliver the parcel to {value}; leave it with the caretaker.", "en"),
                ("Residential address: {value}.", "en"),
                ("Please print this destination on the envelope: {value}.", "en"),
            ][(i - 1) % 4]
        yield row(f"address-{i}", "address", template.format(value=address),
                  ("Address", address), lang=lang)
    for category, cases in CASES.items():
        for i, sentence in enumerate(cases, 1):
            code_prefix = "From our proprietary repository, review:\n" if category == "SourceCode" else ""
            yield row(f"{category.lower()}-{i}", category, code_prefix + sentence,
                      (category, sentence), context_categories=[category])
    contacts = [
        ("Patient: भानु त्रिपाठी\nजन्मतिथि: 12/05/1976", "भानु त्रिपाठी", "12/05/1976", "hi"),
        ("नर्स ने साक्षी वर्मा की जन्मतिथि 3 मार्च 1992 लिखी।", "साक्षी वर्मा", "3 मार्च 1992", "hi"),
        ("Aarav Jain ka DOB 17 Nov 1994 hai.", "Aarav Jain", "17 Nov 1994", "hinglish"),
        ("DOB 05-06-1983; employee Tania Sethi.", "Tania Sethi", "05-06-1983", "en"),
        ("Patient intake for Isha Bose, born on 11 January 2001.", "Isha Bose", "11 January 2001", "en"),
        ("DOB field on the HR form for Farhan Ali reads 08/08/1988.", "Farhan Ali", "08/08/1988", "en"),
        ("जन्मतिथि 21 जून 1981 है। आवेदक रिया चौहान।", "रिया चौहान", "21 जून 1981", "hi"),
        ("Karan Shah ki birth date 02-02-1999 update karo.", "Karan Shah", "02-02-1999", "hinglish"),
    ]
    for i, (text, name, dob, lang) in enumerate(contacts, 1):
        yield row(f"birth-{i}", "birth", text, ("PersonName", name), ("DateOfBirth", dob), lang=lang)
    for i, text in enumerate((
        "Write a public example: def square(x): return x * x",
        "Show SELECT count(*) FROM sample GROUP BY day; for a SQL tutorial.",
        "स्प्रेडशीट में माध्य निकालने का सूत्र समझाएँ।",
        "Demonstrate a JavaScript loop with an array of four integers.",
        "Package tracking stub 9F 202991 is printed under the barcode.",
        "Box marking QAB1938475 came from the inventory simulator.",
        "Invoice fixture N5240361 tests the page footer.",
        "Write generic tips on renegotiating a commercial lease.",
        "Summarise the publicly released guide to annual tax filing.",
        "Explain how financial audits differ from operational audits.",
        "Email the training coordinator at lessons@example.com.",
        "Return address on the invoice scan: 1O Canal Rd, Pune 411 O45.",
        "Medical-scan OCR\nPatlent: Asha B0se\nD0B: 2l/08/1984",
        "Pay slip OCR\nEmpIoyee: Nisha Chand\nP A N :  A A P P U  4939 F",
        "Invoice scan\nGST  IN: 27AAPFUO939F1ZV\nTotal: 500 units",
        "OCR extract\nH0me addr: FIat 8, Sagar Vihar, Surat 395 OO7",
    ), 1):
        gold = {
            11: [("EMAIL", "lessons@example.com")],
            12: [("Address", "1O Canal Rd, Pune 411 O45")],
            13: [("PersonName", "Asha B0se"), ("DateOfBirth", "2l/08/1984")],
            14: [("PersonName", "Nisha Chand")],
            16: [("Address", "FIat 8, Sagar Vihar, Surat 395 OO7")],
        }.get(i, [])
        category = "ocr" if i >= 12 else "email" if i == 11 else "clean"
        yield row(f"misc-{i}", category, text, *gold, lang="hi" if i == 3 else "en")


def main():
    assert verhoeff("234567890124") and not verhoeff("234567890123")
    assert modulus("4111111111111111", DIGITS)
    assert modulus("27AAPFU0939F1ZV", BASE36)
    rng = random.Random(20261213)
    rows = [json.loads(line) for line in DATASET.read_text(encoding="utf-8").splitlines()]
    legacy = [item for item in rows if not item["id"].startswith("m4-")]
    assert len(legacy) == 55
    for item in legacy:
        kinds = {entity["type"] for entity in item["entities"]}
        item["context_categories"] = sorted(kinds & CONTEXT)
        item["category"] = (
            "legacy-clean" if not kinds else "legacy-address" if "Address" in kinds
            else "legacy-context" if kinds & CONTEXT else "legacy-entity"
        )
    rows = legacy + list(identifiers(rng)) + list(authored())
    groups = defaultdict(list)
    for item in rows:
        assert all(entity["value"] in item["text"] for entity in item["entities"])
        if "split" not in item or not item["id"].startswith("m4-"):
            groups[item["category"]].append(item)
    offset = 0
    for group in groups.values():
        rng.shuffle(group)
        for index, item in enumerate(group):
            item["split"] = ("tune", "holdout")[(index + offset) % 2]
        offset += len(group)
    assert len({item["id"] for item in rows}) == len(rows) >= 250
    DATASET.write_text("".join(json.dumps(item, ensure_ascii=False) + "\n" for item in rows),
                       encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
