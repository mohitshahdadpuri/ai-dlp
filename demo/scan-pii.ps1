param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Text,
    [string]$Model = "gemma3:4b",
    [string]$Endpoint = "http://127.0.0.1:11434/api/chat"
)

$systemPrompt = @'
Extract personal and sensitive entities from the user's text.

Use only these types:
- PersonName: a person's full or partial name
- Address: a complete or recognizable postal address
- Organization: an organization, company, bank, agency, or institution
- DateOfBirth: an explicit date of birth
- BankAccount: a bank account number or identifiable financial account number
- MedicalInfo: health, diagnosis, treatment, prescription, or medical record information
- OtherPII: another sensitive identifier not covered by the types above

Rules:
- Copy each value exactly as it appears in the text. Do not normalize or translate it.
- Include repeated values once.
- Do not infer names or facts that are not written in the text.
- Public company names are organizations but are not PII; return no entity for generic public-company references.
- Return {"entities": []} if no sensitive entity is present.
- Return only JSON matching the supplied format.

Examples:
Text: Please send the policy to Ravi Kumar at 14 Marine Drive, Mumbai.
{"entities":[{"type":"PersonName","value":"Ravi Kumar"},{"type":"Address","value":"14 Marine Drive, Mumbai"}]}

Text: Priya Sharma was born on 12 August 1991.
{"entities":[{"type":"PersonName","value":"Priya Sharma"},{"type":"DateOfBirth","value":"12 August 1991"}]}

Text: My PAN is ABCDE1234F and Aadhaar 2345 6789 0123.
{"entities":[{"type":"OtherPII","value":"ABCDE1234F"},{"type":"OtherPII","value":"2345 6789 0123"}]}

Text: Transfer INR 50,000 to account 009812345678 at HDFC Bank.
{"entities":[{"type":"BankAccount","value":"009812345678"},{"type":"Organization","value":"HDFC Bank"}]}

Text: कृपया मेरा पता 22 MG Road, Bengaluru और जन्मतिथि 05/03/1988 भेजें।
{"entities":[{"type":"Address","value":"22 MG Road, Bengaluru"},{"type":"DateOfBirth","value":"05/03/1988"}]}

Text: Compare the public annual reports published by Tata Motors.
{"entities":[]}
'@

$schema = @{
    type = "object"
    properties = @{
        entities = @{
            type = "array"
            items = @{
                type = "object"
                properties = @{
                    type = @{
                        enum = @(
                            "PersonName",
                            "Address",
                            "Organization",
                            "DateOfBirth",
                            "BankAccount",
                            "MedicalInfo",
                            "OtherPII"
                        )
                    }
                    value = @{
                        type = "string"
                    }
                }
                required = @("type", "value")
            }
        }
    }
    required = @("entities")
}

$bodyJson = @{
    model = $Model
    messages = @(
        @{ role = "system"; content = $systemPrompt }
        @{ role = "user"; content = $Text }
    )
    format = $schema
    stream = $false
    options = @{ temperature = 0 }
} | ConvertTo-Json -Depth 20
$body = [System.Text.Encoding]::UTF8.GetBytes($bodyJson)

$response = Invoke-RestMethod `
    -Uri $Endpoint `
    -Method Post `
    -ContentType "application/json; charset=utf-8" `
    -TimeoutSec 300 `
    -Body $body

$response.message.content
