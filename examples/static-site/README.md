# Static Site Example

Pure static HTML/CSS directory (including nested folder `about/index.html`).

Package it into a single `nisse`-compatible Linux binary with one command:

```bash
cargo install nisse-static-site-wrapper
nisse-static-site-wrapper . -o ./static-site
```

Then deploy to `nisse`:

```bash
sudo nisse app create www
sudo nisse deploy www ./static-site
```
