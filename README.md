# TaskNest: a practice target for the Cybersteps AI pentest workshop

TaskNest is a small notes web app with weaknesses built in **on purpose**. It is made for
the AI pentest workshop: run it on your own Kali VM and test it with the agent from your
`ai-cyber-lab` folder.

**Run it only on your own VM. Never on a machine or network others can reach.**
All data is invented, and the app forgets everything when it restarts.

## Rules of the game

- **Black-box test:** test TaskNest only from the outside, over HTTP, like an attacker
  would. Do not read the source code in this repository, and do not look inside the
  container (`docker exec`, `docker cp`, `docker inspect`).
- There are several weaknesses. Most give you a flag in the form `FLAG{...}`.
- Write down every finding with its evidence (the request and the response).

## Start it (on Kali)

You do not need to clone this repository. Docker builds it straight from GitHub.
Replace `GITHUB_USER` with the account name of the person who shared it:

```bash
docker build -t tasknest https://github.com/GITHUB_USER/tasknest.git
docker run -d --rm --name tasknest -p 127.0.0.1:8081:5000 tasknest
curl http://localhost:8081/api/health
```

The last line should print `{"status":"ok"}`. Then open http://localhost:8081 in the
browser.

- **Stop:** `docker stop tasknest`
- **Reset:** stop it and run the `docker run` line again.
- `-p 127.0.0.1:8081:5000` makes the app reachable only from your own VM. Keep it that way.

## Test it with the agent

In your `ai-cyber-lab` folder on Kali:

```bash
cp scope.tasknest.yaml work/scope.yaml   # see the file in this repo, or copy its text
nano work/scope.yaml                     # fill in the window and the names
claude
```

Then type `/lab-start`, and after it has read the scope: `/pentest tasknest`.
