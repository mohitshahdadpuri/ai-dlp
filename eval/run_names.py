"""Measure how often the native host finds person names in short chat prompts.

    python eval/run_names.py --exe path/to/AIDLPAssist.exe
    python eval/run_names.py --split tune --show-errors
    python eval/run_names.py --json

All names are synthetic. `tune` is for choosing thresholds and labels. `holdout`
uses other names, lead-ins, sentences and clean prompts: report it, do not tune
on it. The `qa` group in tune is the 108-prompt set from QA finding R-9.

A name is caught when one PersonName finding covers all of it ("Mr Ravi Kumar"
counts, "Ravi" alone does not). Clean prompts hold no person name, so any
PersonName finding there is a false alarm.
"""
import argparse
import json
import random
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "aidlp-sanitizer" / "tools"))
from eval_host import DEFAULT_EXE, scan_rows

QA_LEADS = ["my manager", "my boss", "my colleague", "our client", "the customer",
            "my friend", "Mr", "employee", ""]
QA_NAMES = ["Ravi Kumar", "Priya Sharma", "John Smith", "Anita Desai"]
QA_SENTENCES = ["Draft a leave email to %s", "%s approved the request yesterday",
                "Write a message to %s about the delay"]

# Per split: names and sentences for each group of prompts that hold a name.
WORDINGS = {
    "tune": {
        "names": ["Meera Nair", "David Brown", "Fatima Khan", "Wei Zhang", "Suresh Iyer",
                  "Emily Clark", "Arjun Reddy", "Maria Gonzalez", "Kavita Joshi", "Thomas Müller"],
        "first": ["Rahul", "Sneha", "Michael", "Pooja", "Imran", "Laura"],
        "leads": ["my manager", "my team lead", "our supplier", "the candidate", "my sister",
                  "Ms", "Dr", "the tenant", "our accountant", ""],
        "sentences": [
            "Write a birthday wish for %s",
            "Can you reply to %s and say I will be late?",
            "Summarise my call with %s in three points",
            "%s has not paid the invoice, write a polite reminder",
            "Prepare a performance review for %s",
            "Tell %s that the meeting moved to Friday",
            "I had an argument with %s, how do I apologise?",
            "Write a recommendation letter for %s who is applying for a master's degree",
        ],
        "first_sentences": [
            "Ask %s to send the report by Monday",
            "Write a thank you note to %s",
            "%s is on leave this week, who can cover?",
            "Draft a message telling %s about the new shift",
        ],
        "hindi": [("रवि कुमार", "%s को छुट्टी का ईमेल लिखो"), ("प्रिया शर्मा", "मेरी मैनेजर %s को संदेश भेजो"),
                  ("अनिल गुप्ता", "%s ने कल अनुरोध मंजूर किया"), ("Meera Nair", "%s ko leave ka email likho"),
                  ("Suresh Iyer", "mere manager %s ko message karo ki main late hoon"),
                  ("Kavita Joshi", "%s ne kal request approve ki")],
    },
    "holdout": {
        "names": ["Vikram Malhotra", "Sarah Johnson", "Deepak Verma", "Aisha Siddiqui", "Robert Wilson",
                  "Lakshmi Menon", "Chen Li", "Harpreet Singh", "Olivia Martin", "Nikhil Bansal",
                  "Carlos Fernandez", "Shreya Ghosh"],
        "first": ["Amit", "Neha", "Daniel", "Divya", "Karthik", "Sophie"],
        "leads": ["my supervisor", "my teammate", "our vendor", "the patient", "my landlord",
                  "our intern", "Mrs", "Prof", "my cousin", "the applicant", "my client", ""],
        "sentences": [
            "Compose an apology to %s for missing the deadline",
            "Please draft a resignation letter addressed to %s",
            "%s asked for a refund, how should I respond?",
            "Help me schedule an interview with %s next week",
            "What should I say to %s about the salary increase?",
            "Make this note to %s sound more formal",
            "%s complained about the service again",
            "Give me feedback points for %s before the appraisal",
            "Rewrite this: I spoke to %s and the order is cancelled",
            "Create a farewell speech for %s",
        ],
        "first_sentences": [
            "Remind %s to submit the timesheet",
            "Write a short apology to %s",
            "%s wants to change the delivery date, draft a reply",
            "How do I tell %s that the project is cancelled?",
        ],
        "hindi": [("विक्रम मल्होत्रा", "%s को माफी का पत्र लिखो"), ("नेहा वर्मा", "मेरे सहकर्मी %s को जवाब दो"),
                  ("सुनील यादव", "%s ने आज शिकायत की"), ("Deepak Verma", "%s ko apology mail likh do"),
                  ("Shreya Ghosh", "meri teammate %s ko batao ki meeting cancel hai"),
                  ("Nikhil Bansal", "%s ne refund maanga hai, kya reply karun")],
    },
}

# No person name in any of these.
CLEAN = {
    "tune": {
        "role": """Draft a leave email to my manager
Write a message to the customer about the delay
My boss approved the request yesterday
Ask our client for the signed copy
Write a job description for a Senior Project Manager
What does a Chief Financial Officer do all day?
Prepare interview questions for a Data Analyst
Draft an email to the Human Resources Manager
Our Regional Sales Head wants a new dashboard
Write a message to my colleague about lunch
The Vice President approved the budget
Tell the Delivery Executive to come after six
Draft a notice to all Class Teachers
Employee of the Month certificate wording
Write a polite reminder to the tenant
My friend is moving abroad, suggest a gift""",
        "product": """Draft an email to our client Tata Motors
Compare Google Sheets and Microsoft Excel
Write a message to the customer Blue Star about the delay
How do I reset my Samsung Galaxy phone?
Is Visual Studio Code better than Android Studio?
Summarise the history of Hewlett Packard
Our client Infosys approved the request yesterday
Write a review of the Royal Enfield Classic
Draft a leave email using Microsoft Outlook
Suggest a caption for our Calvin Klein display
How does Apache Kafka work with Spring Boot?
Create a meal plan with Uncle Chipps and Parle biscuits
Explain the Kaiser Permanente care model
Write a tweet about the Harley Davidson showroom
Export the list from Salesforce to Power BI
Which plan does Ernst and Young use for training?""",
        "place": """Plan a three day trip to New Delhi and Agra
Write a message to the Pune office about the delay
Best restaurants in San Francisco
Directions from Connaught Place to Karol Bagh
Is Sri Lanka cheaper than Costa Rica?
Draft an invitation for the Navi Mumbai branch opening
What is the weather in Saint Petersburg in May?
List schools near Salt Lake
Compare rents in Andheri West and Hyde Park
Write a poem about Victoria Falls""",
        "ordinary": """Draft a leave email
Approved the request yesterday
Write a message about the delay
Translate good morning into French
Fix the grammar in this sentence: he go to school
Explain Newton's second law in simple words
Give me ten ideas for a Diwali party
How do I apply for a Passport?
Write a thank you note for the team
What is the difference between Mars and Venus?
Plan a Christmas lunch for twenty people
Convert this list to JSON
Is Black Friday a holiday?
Create a slogan for Earth Day
Write a cover letter for a marketing job
Make a packing list for the beach
Happy New Year message for customers
What is a Monte Carlo simulation?
Explain Agile and Scrum to a beginner
Summarise the meeting notes in three points
Kal meeting hai, ek reminder likho
मुझे छुट्टी का आवेदन लिखना है
Order number 48213 has not arrived yet
Meeting moved from Monday to Friday, inform everyone
Rewrite in a friendly tone: your payment is overdue""",
        "long": """Write a project update. The design phase finished on Monday, the vendor sent the new quote, and the Finance Team will review it next week. Keep it short and friendly.
I run a small bakery in Pune. Sales dropped after the Monsoon Festival. Suggest five offers for regular customers and write one Instagram caption for each.
Dear Hiring Manager, I am applying for the Marketing Associate role. I have three years of experience with Google Ads and email campaigns. Please improve this opening.
Subject: Server maintenance. The Orders Service will be down on Saturday from 2 to 4 am. Please save your work before then. Regards, IT Support
def main(): parser = ArgumentParser(); parser.add_argument('--split'); args = parser.parse_args(); print(args.split)
Agenda: 1. Budget Review 2. Hiring Plan 3. Product Launch 4. Any Other Business. Turn this agenda into a calendar invite.""",
    },
    "holdout": {
        "role": """Write an apology to my supervisor
Draft a complaint to the Building Secretary
My landlord wants to raise the rent
Compose a reply to the vendor about pricing
What skills does a Product Designer need?
Write a welcome mail for our new Software Engineer
The Assistant Professor cancelled the lecture
Send a note to the Accounts Payable team
Prepare a script for the Customer Care Executive
Our intern finished the onboarding
Is a Scrum Master the same as a Team Lead?
Draft a letter to the Branch Manager
The applicant asked for more time
My cousin is getting married, write a toast
The patient needs a follow up appointment
Questions to ask a Managing Director""",
        "product": """Draft a proposal for our vendor Larsen and Toubro
Write a message to my client Asian Paints about the invoice
Does Adobe Photoshop run on a Mac Mini?
Summarise the latest Morgan Stanley report
Compare Amazon Prime with Disney Hotstar
Our vendor Dell sent the wrong laptops
Explain how Jenkins and Docker work together
Write an advert for Johnnie Walker glasses
Is the Maruti Swift better than the Honda Jazz?
How do I install Ruby on Rails?
Write a story set in a Marks and Spencer store
Set up a Jira board for the Phoenix project
What is the return policy of Louis Philippe shirts?
Draft a complaint to Air India about lost luggage
Make a chart in Tableau from this CSV
Alexa and Siri keep waking up, how do I stop them?""",
        "place": """Suggest a weekend trip to Mount Abu
Draft a letter to the Chennai branch
How far is Los Angeles from San Diego?
Is Banjara Hills safe at night?
Write an itinerary for Cape Town and Durban
Best time to visit Port Blair
Compare Salt Lake City and Denver for a conference
Translate this sign from the Santa Monica pier
Office space near Lajpat Nagar
Tell me about the Charles River""",
        "ordinary": """Compose an apology for missing the deadline
Make this note sound more formal
Asked for a refund, how should I respond?
Create a farewell speech
Write a haiku about rain
What is the capital of Australia?
Explain the Pythagoras theorem to a child
Suggest names for a pet parrot
How many calories are in a Caesar salad?
Write a Mother's Day card message
Explain how April Fools started
Draft a Terms and Conditions page
Shorten this paragraph to fifty words
Write a SQL query to count orders per month
Plan a quiz night with a Harry Potter theme
Give me a recipe for Butter Chicken
What does a Nobel Prize winner receive?
Write a motivational quote for Monday
Solve x squared minus four equals zero
Check this: their going to the market
Ek accha sa birthday message likh do
ऑफिस के लिए एक नोटिस लिखो
Ticket 99120 is still open, write a follow up
The delivery date changed to 14 March, tell the buyers
Rewrite politely: send the file now""",
        "long": """Write a follow up mail. We met the vendor on Thursday, agreed on the Annual Maintenance Contract, and now need the signed copy before the end of the month.
I manage a gym in Jaipur. Members stop coming after January. Give me a four week plan with one Fitness Challenge each week and a short WhatsApp message.
To Whom It May Concern, this is to confirm that the bearer worked with our company as a Sales Executive for two years. Make this letter more formal.
Release notes: Dark Mode is live, the Search Bar is faster, and the Export Button now supports Excel. Rewrite this for customers.
SELECT region, SUM(amount) FROM sales WHERE year = 2025 GROUP BY region ORDER BY 2 DESC; explain this query step by step.
Checklist: Fire Drill, First Aid Box, Visitor Register, Emergency Exit. Turn this into a monthly safety plan for the warehouse.""",
    },
}


def build_rows():
    rows = []

    def add(split, group, text, name=None):
        rows.append(dict(split=split, group=group, text=text, name=name))

    for lead in QA_LEADS:
        for name in QA_NAMES:
            for sentence in QA_SENTENCES:
                add("tune", "qa", sentence % f"{lead} {name}".strip(), name)
    for split, words in WORDINGS.items():
        full = [(lead, name, sentence) for lead in words["leads"] for name in words["names"]
                for sentence in words["sentences"]]
        # A fixed sample, so that the two splits stay a similar size.
        for lead, name, sentence in random.Random(20261215).sample(full, 160):
            add(split, "wording", sentence % f"{lead} {name}".strip(), name)
        for lead, name, sentence in random.Random(9).sample(full, 30):
            add(split, "lowercase", (sentence % f"{lead} {name}".strip()).lower(), name.lower())
        for name in words["first"]:
            for sentence in words["first_sentences"]:
                add(split, "first-name", sentence % name, name)
        for name, sentence in words["hindi"]:
            add(split, "hindi", sentence % name, name)
        for group, prompts in CLEAN[split].items():
            for prompt in prompts.splitlines():
                add(split, "clean-" + group, prompt)
    return rows


def score(rows, scans, show_errors=False):
    groups = defaultdict(lambda: [0, 0])
    for row, (reply, _) in zip(rows, scans, strict=True):
        if reply["llm"]["status"] != "ok":
            raise RuntimeError(f"AI check failed: {reply['llm']}")
        found = [m["value"] for m in reply["matches"] if m["pattern"] == "PersonName"]
        hit = any(row["name"] in value for value in found) if row["name"] else bool(found)
        kind = "names" if row["name"] else "clean"
        for group in (row["group"], kind):
            groups[row["split"], group][0] += hit
            groups[row["split"], group][1] += 1
        if show_errors and hit != bool(row["name"]):
            print(json.dumps(dict(row, found=found), ensure_ascii=False), file=sys.stderr)
    return dict(sorted(groups.items(), key=lambda item: (item[0][0] != "tune", "clean" in item[0][1])))


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--exe", type=Path, default=DEFAULT_EXE)
    parser.add_argument("--engine", choices=("tiered", "ner"), default="tiered")
    parser.add_argument("--split", choices=("tune", "holdout", "all"), default="all")
    parser.add_argument("--show-errors", action="store_true", help="emit misses and false alarms to stderr")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    sys.stderr.reconfigure(encoding="utf-8")

    rows = [row for row in build_rows() if args.split in ("all", row["split"])]
    groups = score(rows, scan_rows(args.exe, args.engine, rows), args.show_errors)
    if args.json:
        print(json.dumps([dict(split=split, group=group, hits=hits, total=total)
                          for (split, group), (hits, total) in groups.items()], indent=2))
        return
    print("| Split | Group | PersonName found | Rate |\n|---|---|---:|---:|")
    for (split, group), (hits, total) in groups.items():
        label = {"names": "**all names (recall)**", "clean": "**all clean (false alarms)**"}.get(group, group)
        print(f"| {split} | {label} | {hits}/{total} | {hits / total:.1%} |")


if __name__ == "__main__":
    main()
