# GhostText for VS Code

Diagnostics for hidden text and prompt-injection patterns that AI agents
see but you don't. The extension launches the `ghosttext lsp` server and
shows its findings as editor diagnostics while you type.

## Requirements

The `ghosttext` binary must be available (the extension does not bundle it):

```console
$ cargo install ghosttext
```

…or download a prebuilt binary from
[GitHub Releases](https://github.com/BananovoeDerevo/ghosttext/releases).

## Settings

| Setting          | Default     | Meaning                                      |
| ---------------- | ----------- | -------------------------------------------- |
| `ghosttext.path` | `ghosttext` | Path to the ghosttext binary on your machine |

## Development

```console
$ npm install
$ npm run compile
$ npx vsce package
```

This produces `ghosttext-<version>.vsix`, installable via
*Extensions: Install from VSIX…* or:

```console
$ code --install-extension ghosttext-*.vsix
```
