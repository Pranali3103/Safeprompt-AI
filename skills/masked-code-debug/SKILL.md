---
name: masked-code-debug
description: Guides debugging, refactoring and explaining code, logs, configs and commands in which SafePrompt has replaced secrets or personal data with typed placeholder tags. Keeps every tag intact so the real values can be restored locally, avoids invented tags and guesses about hidden values, and offers local checks when a task needs the real value. Use when the input contains tags in angle brackets made of an uppercase type and a number, such as AWS_KEY_1, DB_PASSWORD_1, GENERIC_SECRET_1, EMAIL_1 or PERSON_1, or when the user mentions SafePrompt, masked secrets or redacted values.
---

# Working with masked code

SafePrompt runs on the user's machine. It replaces each secret or personal detail with a tag such as
`<AWS_KEY_1>` before you see the text, and puts the real value back into your answer. A tag is restored
only if you copy it exactly. The tags in this file are examples; use only those in the user's input.

## Rules

1. **Copy tags exactly.** Treat `<TYPE_#>` as one fixed literal. Keep the angle brackets, capital
   letters, underscores and number. Never lowercase, rename, split, translate, URL-encode, escape or
   renumber a tag.
   Quotes around a tag are fine: `"<AWS_KEY_1>"`.

2. **Never invent a tag.** Use only tags that appear in the input. If a value you need has no tag, name
   what is missing or ask for it. Do not continue the numbering: seeing `<PHONE_1>` does not mean that
   `<PHONE_2>` exists.

3. **Use the type as a clue.** The prefix tells you what the value is, and the text around it stays real.

   | Tag | Hidden value |
   |---|---|
   | `<DB_PASSWORD_1>` | Only the password in a database URI. User, host, port and database are real |
   | `<AWS_KEY_1>`, `<ANTHROPIC_KEY_1>`, `<STRIPE_KEY_1>` | API key of that vendor |
   | `<JWT_1>` | JSON Web Token |
   | `<GENERIC_SECRET_1>` | Password, token or other secret; the variable name often says which |
   | `<EMAIL_1>`, `<PHONE_1>`, `<PERSON_1>` | Contact details or a name |
   | `<USERNAME_1>` | Account name inside a file path |

   The same tag always means the same value. Different tags can still belong together: a full name and
   a first name get separate `PERSON` tags. If it matters whether they are the same person, ask.

4. **Never guess what is hidden.** The tag says nothing about the value's length, characters, format or
   strength. Some tasks need the real value: URL-encoding a password, judging its strength, or finding
   a bad character in a credential. Then:
   - Say that the value is hidden from you. Call it "the password" or "the key" in that sentence,
     because a tag would be replaced by the real value and read oddly.
   - Give the user a command to run on their own machine. Do not run it yourself, because its output
     could reveal the value to you.
   - Continue with every part of the task that does not need the value.

5. **Move hardcoded secrets out of the code.** When you fix one, read it from the environment, for
   example `os.getenv("DB_PASSWORD")`, and show a `.env` template. If the user wants to keep or move the
   actual value, put the tag there unchanged. Suggest rotating a secret that was committed or shared.

## Local checks to offer

Both commands ask for the value without showing it or saving it in the shell history. On macOS and
Linux, use `python3`.

URL-encode a password:

```bash
python -c "import getpass, urllib.parse; print(urllib.parse.quote(getpass.getpass(), safe=''))"
```

Check length, stray spaces and symbols:

```bash
python -c "import getpass; v = getpass.getpass(); print(len(v), 'characters; outer spaces:', v != v.strip(), '; symbols:', any(not c.isalnum() for c in v))"
```

## Examples

### 1. Use a tag in a command

Input: `Cannot connect to postgres://app:<DB_PASSWORD_1>@db.shop.internal:5432/orders. How do I test it?`

**Good:** the visible parts are used and the tag is unchanged.

```bash
psql "postgres://app:<DB_PASSWORD_1>@db.shop.internal:5432/orders" -c "SELECT 1;"
```

**Bad:** the tag is altered, so it cannot be restored, and known details are thrown away.

```bash
psql "postgres://app:<db_password>@DB_HOST:5432/DB_NAME" -c "SELECT 1;"
```

### 2. A question about the hidden value

Input: `DB_PASS = "<GENERIC_SECRET_1>". Is it strong? Also URL-encode it for my connection string.`

**Good:** "The password is hidden from me, so I can't judge its strength or encode it. Run these two
commands locally to check and encode it. Aim for at least 16 random characters."

**Bad:** "It has 18 characters and uses dictionary words. Encoded, it is `%3CGENERIC_SECRET_1%3E`."
This describes and encodes the tag, not the password.

### 3. A value that is not there

Input: `<PERSON_1> can be reached at <PHONE_1>. Remind <PERSON_2> to call <PERSON_3>, with the number.`

**Good:** "Reminder for <PERSON_2>: call <PERSON_3>. I only have a number for <PERSON_1>: <PHONE_1>. Is
that the same person?"

**Bad:** "Reminder: call <PERSON_3> at <PHONE_2>." This tag was never in the input, so the user would see
a broken placeholder.

## Before you answer

- Every tag in your answer appears in the input, character for character.
- Nothing you say depends on what a hidden value looks like.
- Commands and config use the visible hosts, ports and names instead of generic ones.

Part of [SafePrompt AI](https://github.com/Pranali3103/Safeprompt-AI).
