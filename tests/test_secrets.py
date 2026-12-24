import unittest

from sentinelle import secrets

# Fake secrets are built by concatenation so that this file triggers no scanner.
AWS = "AKI" + "A" + "ABCDEFGHIJKLMNOP"
GH = "gh" + "p_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"
PWD = "Zx9" + "!fake" + "NotARealOne"


class SecretsTest(unittest.TestCase):
    def rules(self, text):
        return [f.rule_id for f in secrets.scan("f.txt", text)]

    def test_aws_detected_and_masked(self):
        found = secrets.scan("f.txt", f"key = {AWS}\n")
        self.assertEqual([f.rule_id for f in found], ["SEC001"])
        self.assertNotIn(AWS, found[0].message)
        self.assertIn("AKIA…", found[0].message)

    def test_aws_clean(self):
        self.assertEqual(self.rules("AKIA is a prefix, key=AKIAshort\n"), [])

    def test_github_detected_and_masked(self):
        found = secrets.scan("f.txt", f"token: {GH}\n")
        self.assertIn("SEC002", [f.rule_id for f in found])
        for f in found:
            self.assertNotIn(GH, f.message)
            self.assertNotIn(GH[:8], f.message)  # at most 4 characters
        self.assertIn("ghp_…", next(f.message for f in found if f.rule_id == "SEC002"))

    def test_github_clean(self):
        self.assertEqual(self.rules("ghp_tooshort\n"), [])

    def test_pem_detected_without_value(self):
        found = secrets.scan("k.pem", PEM + "\nMIIE...\n")
        self.assertEqual([f.rule_id for f in found], ["SEC003"])
        self.assertEqual(found[0].line, 1)

    def test_pem_public_key_clean(self):
        self.assertEqual(self.rules("-----BEGIN " + "PUBLIC KEY-----\n"), [])

    def test_generic_detected_value_hidden(self):
        found = secrets.scan("c.py", f'password = "{PWD}"\n')
        self.assertEqual([f.rule_id for f in found], ["SEC004"])
        self.assertNotIn(PWD[:4], found[0].message)
        self.assertNotIn(PWD, found[0].message)

    def test_generic_unquoted_yaml(self):
        self.assertEqual(self.rules(f"api_key: {PWD}\n"), ["SEC004"])

    def test_generic_clean_cases(self):
        for line in (
            'password = "changeme123"',        # placeholder
            'password = "aaaaaaaaaaaa"',        # low entropy
            'password = os.environ["DB_PWD"]',  # code
            "token = get_token()",              # code
            "password: ${DB_PASSWORD}",         # variable
            'secret = "short"',                 # too short
            "token = some_variable_name",       # bare identifier
        ):
            self.assertEqual(self.rules(line + "\n"), [], line)

    def test_generic_password_is_high(self):
        self.assertEqual(secrets.scan("c.py", f'password = "{PWD}"\n')[0].severity, "high")

    def test_quoted_value_with_spaces_is_medium(self):
        label = "Mot de passe " + "oublié"
        found = secrets.scan("f.py", f'password_label = "{label}"\n')
        self.assertEqual([(f.rule_id, f.severity) for f in found], [("SEC004", "medium")])

    def test_password_with_parentheses(self):
        value = "Kq7(" + "vR2mLw9z)Tn4"
        found = secrets.scan("f.py", f'password = "{value}"\n')
        self.assertEqual([(f.rule_id, f.severity) for f in found], [("SEC004", "high")])
        self.assertNotIn(value[:4], found[0].message)

    def test_environment_lookups_clean(self):
        for line in (
            'password = os.environ["DB_PASSWORD"]',
            'token = os.getenv("API_TOKEN")',
            'password = getenv("DB_PASSWORD")',
            'api_key = os.environ.get("API_KEY", "")',
        ):
            self.assertEqual(self.rules(line + "\n"), [], line)

    def test_secret_names_are_whole_words(self):
        for key in ("auth_token", "accessToken", "apiKey", "APIKey", "x-api-key", "DB_PASSWORD", "app.secret"):
            self.assertEqual(self.rules(f'{key} = "{PWD}"\n'), ["SEC004"], key)
        for key in ("tokenizer", "tokenizer_class", "TOKENIZER", "secretary", "max_tokens"):
            self.assertEqual(self.rules(f'{key} = "{PWD}"\n'), [], key)

    def test_glued_secret_names(self):
        for key in ("PGPASSWORD", "dbpassword", "DBPassword", "mypassword1", "passwords", "secretkey",
                    "authtoken", "auth_token", "accessToken", "apiKey", "DB_PWD"):
            self.assertEqual(self.rules(f'{key} = "{PWD}"\n'), ["SEC004"], key)

    def test_lookalike_names_ignored(self):
        for key in ("tokenizer", "TOKENIZER_PATH", "detokenizer", "special_tokens", "max_tokens",
                    "tokenization", "PublicKeyToken", "secretary", "passwordless"):
            self.assertEqual(self.rules(f'{key} = "{PWD}"\n'), [], key)

    def test_public_key_token_excluded(self):
        value = "0f3a9c7e" + "51b2d864"
        for key in ("publicKeyToken", "PublicKeyToken", "public_key_token"):
            self.assertEqual(self.rules(f'{key}="{value}"\n'), [], key)

    def test_pem_header_alone_ignored(self):
        for text in (
            PEM + "\n",
            f"check 'private key refused' 400 \"$(keys '{PEM}')\"\ncheck 'their names are kept' 1\n",
            f'HEADER = "{PEM}"\nprint("nothing")\n',
        ):
            self.assertEqual(self.rules(text), [], text)

    def test_pem_body_forms(self):
        body = "b3BlbnNzaC1rZXkt" + "djEAAAAABG5vbmUAAAAEbm9uZQ"
        der = "MHcCAQEE" + "IAbcdEfgh"
        for text in (
            f"{PEM}\n{body}\n",
            f"{PEM}\n{der}\n",
            f"{PEM}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,AB12\n\n{body}\n",
            '{"private_key": "' + PEM + "\\n" + der + '\\n"}',
            f'k = "{PEM}\\r\\n" +\n    "{der}"\n',
            f"key: |\n  {PEM}\n  {body}\n",
        ):
            found = secrets.scan("f", text)
            self.assertEqual([f.rule_id for f in found], ["SEC003"], text)

    def test_url_credentials_detected_and_hidden(self):
        for scheme, password in (("postgres", "pass"), ("mongodb+srv", "p@ss-w0rd"), ("https", "tok")):
            url = scheme + "://user:" + password + "@host/db"
            found = secrets.scan("f", url + "\n")
            self.assertEqual([(f.rule_id, f.severity) for f in found], [("SEC005", "high")], url)
            self.assertNotIn(password + "@", found[0].message)
            self.assertNotIn("user", found[0].message)

    def test_url_credentials_clean(self):
        at = "@"
        for line in (
            "git" + at + "github.com:org/repo.git",
            "https://user" + at + "host/x",
            "http://host:8080/p" + at + "x",
            "http://localhost:3000?email=a" + at + "b.com",
            "postgres://user:${DB_PASS}" + at + "host",
            "postgres://user:<password>" + at + "host",
            "postgres://user:****" + at + "host",
        ):
            self.assertEqual(self.rules(line + "\n"), [], line)

    def test_line_numbers(self):
        found = secrets.scan("f", f"a\nb\nkey={AWS}\n")
        self.assertEqual(found[0].line, 3)


if __name__ == "__main__":
    unittest.main()
