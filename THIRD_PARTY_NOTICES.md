# Rill/3 · v1.1.1-alpha third-party notices

Rill is distributed under the [GNU General Public License, version 3](LICENSE). Third-party components retain their own copyrights, terms, disclaimers and attribution notices. The lists cover multiple targets. A given application may include only a subset.

| Component group | Inventory and local texts |
| :--- | :--- |
| Go runtime, standard library, direct and transitive modules, embedded code | [Go notices](third_party/go/README.md) |
| Android release dependencies, native libraries and build tooling | [Android notices](third_party/android/README.md) |
| Fonts, icons, desktop resources and document assets | [Resource notices](third_party/assets/README.md) |

Keep this file, `LICENSE` and the entire `third_party/` directory together. Follow the linked component terms when redistributing or modifying the software. License texts and attribution files in this bundle pertain to their identified components.

## 第三方许可

Rill 本身采用 [GPLv3](LICENSE)。第三方组件保留各自的版权、许可、免责声明与署名要求。上表按组件类型列出适用的版本、来源及许可原文。再分发时，请将本文件、`LICENSE` 和完整的 `third_party/` 目录一并提供，按组件各自的许可处理。

## Distribution record

The [v1.1.1-alpha release](https://github.com/Chuyuuuu/Rill3/releases/tag/v1.1.1-alpha) includes a supplementary `THIRD_PARTY_NOTICES.zip`. The original 16 binaries and installers and their `SHA256SUMS.txt` remain unchanged. The tag points to a single source snapshot on [legacy](https://github.com/Chuyuuuu/Rill3/tree/legacy). This snapshot retains the release program sources and build inputs, adds notices and distribution guidance, and uses PDF standard fonts for the archived paper's cover logo. Embedded build revision identifiers predate the snapshot. One Linux GUI binary records a modified worktree. The metadata does not establish a byte-for-byte rebuild.

原发布的 16 个二进制及安装包、原校验文件均保持不变，许可压缩包单独附在同一发布页。标签对应保留原程序源码和构建输入的独立快照。归档论文封面字标改用 PDF 标准字体。旧二进制内记录的是原构建修订号，Linux amd64 图形客户端记录了构建时工作区有改动，无法仅凭这些信息确认逐字节复现。
