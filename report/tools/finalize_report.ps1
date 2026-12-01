# Opens report/STMA_Report.docx in Microsoft Word, updates the outline, and
# exports report/STMA_Report.pdf. Close the report in Word before running.
#
#   powershell -ExecutionPolicy Bypass -File report/tools/finalize_report.ps1
#
# Word works on a copy in the temp folder: exporting directly into the project
# folder hung without showing any message. Do not add $doc.Fields.Update();
# that call did not finish either.
$ErrorActionPreference = "Stop"
$report = Split-Path -Parent $PSScriptRoot
$work = Join-Path ([IO.Path]::GetTempPath()) "stma_report_$PID"
New-Item -ItemType Directory -Force $work | Out-Null
Copy-Item "$report\STMA_Report.docx" "$work\STMA_Report.docx"

try {
    $word = New-Object -ComObject Word.Application
    $word.Visible = $false
    $word.DisplayAlerts = 0
    try {
        $doc = $word.Documents.Open("$work\STMA_Report.docx")
        try {
            foreach ($toc in $doc.TablesOfContents) { $toc.Update() }
            $doc.Save()
            $doc.ExportAsFixedFormat("$work\STMA_Report.pdf", 17)      # 17 = PDF
            $pages = $doc.ComputeStatistics(2)
        }
        finally { $doc.Close($false) }
    }
    finally { $word.Quit() }
    Copy-Item "$work\STMA_Report.docx", "$work\STMA_Report.pdf" $report -Force
    Write-Output "saved $report\STMA_Report.pdf ($pages pages)"
}
finally { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
