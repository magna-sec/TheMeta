# PE Metadata Editor

Automates the PE file metadata patching you would otherwise do manually in Resource Hacker — version info strings, application icon, and optional binary resource padding for entropy.

## Requirements

```
pip install -r requirements.txt   # pyyaml, pywin32
```

---

## Usage

### 1. Pick or create a profile

```
profiles/
  microsoft_svchost.yaml
  microsoft_explorer.yaml
  microsoft_onedrive.yaml
  microsoft_edge.yaml
  microsoft_runtimebroker.yaml
  google_chrome.yaml
```

Each profile sets `output` (the final filename) and the version info fields. Copy and edit one as needed.

### 2. Patch

```
python pe_meta_editor.py <input.exe> profiles/<profile>.yaml
python pe_meta_editor.py <input.exe> profiles/<profile>.yaml --verbose
```

The tool works on an intermediate copy; the output name is only applied as the final step. Verify with **right-click → Properties → Details**.

---

## How it works

| Step | What happens |
|------|-------------|
| Copy | Input → `<stem>._work` (original never touched) |
| Version info | Builds and writes a binary `VS_VERSION_INFO` blob (`RT_VERSION`) |
| Icon | Parses `.ico`, writes `RT_ICON` entries + `RT_GROUP_ICON` directory |
| Binary padding | Embeds a large file as `RT_RCDATA` to raise PE entropy (optional) |
| Rename | `<stem>._work` → `output` filename |

---

## Profile fields

```yaml
output: "svchost.exe"          # final output filename

version_info:
  CompanyName:      "..."
  FileDescription:  "..."
  FileVersion:      "10.0.x.x"     # also sets VS_FIXEDFILEINFO
  InternalName:     "..."          # should match output filename (no ext)
  LegalCopyright:   "..."
  OriginalFilename: "..."          # should match output filename
  ProductName:      "..."
  ProductVersion:   "10.0.x.x"    # also sets VS_FIXEDFILEINFO

icon: "icons/myapp.ico"        # single icon (RT_GROUP_ICON id=1)

# Multiple icons:
# icons:
#   - path: "icons/main.ico"
#     group_id: 1

# Embed a DLL to raise entropy (optional):
# add_resources:
#   - path: "C:\\Windows\\System32\\ntdll.dll"
#     type: 10    # RT_RCDATA
#     name: 101
```

> **Note:** `InternalName` and `OriginalFilename` should match the actual filename the binary is saved as — mismatches are a common heuristic detection signal.

---

## Project layout

```
pe_meta_editor.py      main patcher
example.yaml           annotated reference config
profiles/              ready-to-use metadata profiles
icons/                 place .ico files here
requirements.txt
```
