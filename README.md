# VMDetect

A portable Windows command-line utility that summarizes virtualization evidence from local Windows inventory. The report distinguishes observations, absent signals, and missing inventory.

## Quick start

Build on a machine with Go 1.24 or later.

```powershell
go build -trimpath -o vmdetect.exe ./cmd/vmdetect
.\vmdetect.exe
.\vmdetect.exe -format json > vm-report.json
```

Windows PowerShell and CIM must be available on the reporting machine. The bundled signature data works offline. Each report contains a versioned schema, summary, and evidence rows. See the [sample report](examples/report.json). The JSON omits host names, serial numbers, MAC addresses, and the raw manufacturer and model values.

A positive hypervisor property can also occur on a physical host. Use the evidence rows when documenting an environment. Exit code 1 indicates an inventory or output failure, and exit code 2 indicates invalid arguments.

```sh
go test ./...
go vet ./...
```

The source is distributed under GPL-3.0-or-later, as specified in the source headers and the [license](LICENSE).
