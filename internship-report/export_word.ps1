$ErrorActionPreference = 'Stop'
$reportPath = 'D:\FYP\internship-report\output\VulsDetector_Internship_Report.docx'
$pdfPath = 'D:\FYP\internship-report\output\VulsDetector_Internship_Report.pdf'
$manifestPath = 'D:\FYP\internship-report\tmp\word_export.json'
$wordApp = $null
$reportDoc = $null
function Get-ReportHash([string]$path) {
    $reportStream = [IO.File]::OpenRead($path)
    $reportHasher = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($reportHasher.ComputeHash($reportStream))).Replace('-', '')
    }
    finally {
        $reportHasher.Dispose()
        $reportStream.Dispose()
    }
}
try {
    $wordApp = New-Object -ComObject Word.Application
    if ($wordApp.Documents.Count -ne 0) {
        throw 'The new automation instance contains existing documents; leaving it untouched.'
    }
    $wordApp.Visible = $false
    $wordApp.DisplayAlerts = 0
    $wordApp.AutomationSecurity = 3
    $reportDoc = $wordApp.Documents.Open($reportPath, $false, $false, $false)
    $reportOutline = $reportDoc.Styles.Item('Heading 1').ListTemplate
    $reportOutline.ListLevels.Item(2).NumberStyle = 0
    $reportOutline.ListLevels.Item(2).NumberFormat = '%1.%2'
    $reportOutline.ListLevels.Item(2).TrailingCharacter = 1
    $reportOutline.ListLevels.Item(2).ResetOnHigher = 1
    $reportOutline.ListLevels.Item(2).StartAt = 1
    $reportOutline.ListLevels.Item(2).LinkedStyle = 'Heading 2'
    $reportDoc.Styles.Item('Heading 2').LinkToListTemplate($reportOutline, 2)
    for ($pass = 1; $pass -le 3; $pass++) {
        $reportDoc.Fields.Update() | Out-Null
        for ($index = 1; $index -le $reportDoc.TablesOfContents.Count; $index++) {
            $reportDoc.TablesOfContents.Item($index).Update()
        }
        for ($index = 1; $index -le $reportDoc.TablesOfFigures.Count; $index++) {
            $reportDoc.TablesOfFigures.Item($index).Update()
        }
        $reportDoc.Repaginate()
    }
    foreach ($section in $reportDoc.Sections) {
        foreach ($footer in $section.Footers) {
            $footer.Range.Fields.Update() | Out-Null
        }
    }
    $reportDoc.Save()
    $reportDoc.ExportAsFixedFormat($pdfPath, 17)
    $headingPages = @()
    foreach ($paragraph in $reportDoc.Paragraphs) {
        $styleName = [string]$paragraph.Style.NameLocal
        if ($styleName -match '^Heading [12]$' -or $styleName -eq 'ReferencesTitle') {
            $headingPages += [pscustomobject]@{
                text = $paragraph.Range.Text.Trim()
                number = $paragraph.Range.ListFormat.ListString
                style = $styleName
                page = $paragraph.Range.Information(1)
            }
        }
    }
    $reportPageCount = $reportDoc.ComputeStatistics(2)
    $reportContentsCount = $reportDoc.TablesOfContents.Count
    $reportDoc.Close(0)
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($reportDoc)
    $reportDoc = $null
    $exportManifest = [pscustomobject]@{
        exporter = 'Microsoft Word COM using a hidden owned automation instance'
        pages = $reportPageCount
        tocCount = $reportContentsCount
        headingPages = $headingPages
        docxSha256 = Get-ReportHash $reportPath
        pdfSha256 = Get-ReportHash $pdfPath
    }
    $exportManifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
    [pscustomobject]@{pages=$exportManifest.pages; contents=$exportManifest.tocCount; pdf=$pdfPath} | ConvertTo-Json -Compress
}
finally {
    if ($null -ne $reportDoc) {
        $reportDoc.Close(0)
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($reportDoc)
    }
    if ($null -ne $wordApp) {
        if ($wordApp.Documents.Count -eq 0) {
            $wordApp.Quit()
        }
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($wordApp)
    }
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
}
