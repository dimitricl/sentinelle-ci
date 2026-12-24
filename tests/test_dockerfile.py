import unittest

from sentinelle import dockerfile


def rules(text):
    return sorted(f.rule_id for f in dockerfile.scan("Dockerfile", text))


GOOD = "FROM python:3.12-slim\nRUN pip install flask\nUSER app\n"


class DockerfileTest(unittest.TestCase):
    def test_names(self):
        for name in ("Dockerfile", "Dockerfile.dev", "api.Dockerfile"):
            self.assertTrue(dockerfile.is_dockerfile(name), name)
        for name in ("dockerfile.txt", "Dockerfiles", "README.md"):
            self.assertFalse(dockerfile.is_dockerfile(name), name)

    def test_clean(self):
        self.assertEqual(rules(GOOD), [])

    def test_untagged_and_latest(self):
        self.assertEqual(rules("FROM ubuntu\nUSER app\n"), ["DOCK001"])
        self.assertEqual(rules("FROM ubuntu:latest\nUSER app\n"), ["DOCK001"])
        self.assertEqual(rules("FROM registry:5000/team/img\nUSER app\n"), ["DOCK001"])

    def test_tag_digest_scratch_ok(self):
        self.assertEqual(rules("FROM registry:5000/img:1.2\nUSER a\n"), [])
        self.assertEqual(rules("FROM img@sha256:" + "a" * 64 + "\nUSER a\n"), [])
        self.assertEqual(rules("FROM scratch\nUSER a\n"), [])

    def test_no_user_and_root(self):
        self.assertEqual(rules("FROM python:3.12\n"), ["DOCK002"])
        self.assertEqual(rules("FROM python:3.12\nUSER root\n"), ["DOCK002"])
        self.assertEqual(rules("FROM python:3.12\nUSER 0:0\n"), ["DOCK002"])

    def test_multistage_only_final_stage_counts(self):
        text = "FROM golang:1.22 AS build\nRUN go build\nFROM alpine:3.20\nUSER app\n"
        self.assertEqual(rules(text), [])
        text = "FROM golang:1.22 AS build\nUSER app\nFROM alpine:3.20\n"
        self.assertEqual(rules(text), ["DOCK002"])

    def test_from_stage_inherits_user_and_is_not_an_image(self):
        text = "FROM python:3.12 AS base\nUSER app\nFROM base\nRUN true\n"
        self.assertEqual(rules(text), [])
        text = "FROM python:3.12 AS base\nUSER root\nFROM base AS final\n"
        self.assertEqual(rules(text), ["DOCK002"])

    def test_secret_in_env_and_arg(self):
        pwd = "hunter" + "2"
        self.assertEqual(rules(GOOD + f"ENV DB_PASSWORD={pwd}\n"), ["DOCK003"])
        self.assertEqual(rules(GOOD + f"ENV API_TOKEN {pwd}\n"), ["DOCK003"])
        self.assertEqual(rules(GOOD + f"ARG SECRET_KEY={pwd}\n"), ["DOCK003"])
        found = dockerfile.scan("Dockerfile", GOOD + f"ENV DB_PASSWORD={pwd}\n")
        self.assertNotIn(pwd, found[0].message)

    def test_secret_clean(self):
        self.assertEqual(rules(GOOD + "ARG API_TOKEN\nENV PATH=/x\nENV TOKEN=$FOO\n"), [])

    def test_add_url(self):
        self.assertEqual(rules(GOOD + "ADD https://x.org/a.tgz /opt/\n"), ["DOCK004"])
        self.assertEqual(rules(GOOD + "ADD app.tgz /opt/\n"), [])

    def test_curl_pipe_shell(self):
        self.assertEqual(rules(GOOD + "RUN curl -fsSL https://x.org/i.sh | sh\n"), ["DOCK005"])
        self.assertEqual(rules(GOOD + "RUN wget -qO- https://x.org/i | sudo bash\n"), ["DOCK005"])
        self.assertEqual(rules(GOOD + 'RUN bash -c "$(curl -fsSL https://x.org/i)"\n'), ["DOCK005"])
        self.assertEqual(rules(GOOD + "RUN curl -o /tmp/f https://x.org/f\n"), [])

    def test_curl_shell_variants(self):
        for run in (
            "curl https://x.org/i | /bin/bash",
            "curl https://x.org/i | /usr/bin/env bash",
            "curl https://x.org/i | env sh",
            "curl https://x.org/i | sudo -E bash",
            "curl https://x.org/i | sudo -u root sh",
            "curl https://x.org/i | sudo --preserve-env /bin/bash -s",
            'curl "https://x.org/i?a=1&b=2" | sh',
            "wget -qO- 'https://x.org/i;v=2' | bash",
        ):
            self.assertEqual(rules(GOOD + f"RUN {run}\n"), ["DOCK005"], run)

    def test_curl_without_shell_pipe(self):
        for run in (
            "curl https://x.org/i | grep sh",
            "curl https://x.org/i | sha256sum",
            "curl https://x.org/i | sudo tee /etc/x.sh",
            'curl "https://x.org/i?a&b" -o f && sh f',
            "curl https://x.org/i -o f; cat f | sh",
        ):
            self.assertEqual(rules(GOOD + f"RUN {run}\n"), [], run)

    def test_pwd_in_env_and_arg(self):
        value = "hunter" + "2"
        self.assertEqual(rules(GOOD + f"ENV DB_PWD={value}\n"), ["DOCK003"])
        self.assertEqual(rules(GOOD + f"ARG MYSQLPWD={value}\n"), ["DOCK003"])
        self.assertEqual(rules(GOOD + "ENV PWD=/app\nENV OLDPWD=/tmp\n"), [])

    def test_continued_lines_and_line_number(self):
        text = "FROM python:3.12\nUSER app\nRUN apt-get update \\\n  # comment\n  && curl https://x.org/i | sh\n"
        found = dockerfile.scan("Dockerfile", text)
        self.assertEqual([(f.rule_id, f.line) for f in found], [("DOCK005", 3)])


if __name__ == "__main__":
    unittest.main()
