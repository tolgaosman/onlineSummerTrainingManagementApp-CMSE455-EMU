# Opens STMA_CMSE456_REPORT_20450216_TOLGAOSMANFALAY.docx (project folder) in Microsoft Word and updates the
# outline. Close the report in Word before running.
#
#   powershell -ExecutionPolicy Bypass -File report/tools/finalize_report.ps1
#
# Word works on a copy in the temp folder: exporting directly into the project
# folder hung without showing any message. Do not add $doc.Fields.Update();
# that call did not finish either.
$ErrorActionPreference = "Stop"
$report = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$work = Join-Path ([IO.Path]::GetTempPath()) "stma_report_$PID"
New-Item -ItemType Directory -Force $work | Out-Null
Copy-Item "$report\STMA_CMSE456_REPORT_20450216_TOLGAOSMANFALAY.docx" "$work\STMA_CMSE456_REPORT_20450216_TOLGAOSMANFALAY.docx"

try {
    $word = New-Object -ComObject Word.Application
    $word.Visible = $false
    $word.DisplayAlerts = 0
    try {
        $doc = $word.Documents.Open("$work\STMA_CMSE456_REPORT_20450216_TOLGAOSMANFALAY.docx")
        try {
            foreach ($toc in $doc.TablesOfContents) { $toc.Update() }
            $doc.Save()
            $pages = $doc.ComputeStatistics(2)
        }
        finally { $doc.Close($false) }
    }
    finally { $word.Quit() }
    Copy-Item "$work\STMA_CMSE456_REPORT_20450216_TOLGAOSMANFALAY.docx" $report -Force
    Write-Output "saved $report\STMA_CMSE456_REPORT_20450216_TOLGAOSMANFALAY.docx ($pages pages)"
}
finally { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
