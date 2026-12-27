# Reads DBTEST with Excel, as a person does it: tables and a pivot table from an ODBC source.
# Usage: UGARIT_TEST_DATABASE=dbtest with_server.py <admin> <server> python run_odbc_test.py <driver> powershell -File test_excel.ps1
param([Parameter(Mandatory)][string]$Source)
$ErrorActionPreference = 'Stop'
$connection = "ODBC;$Source;Server=$env:UGARIT_TEST_HOST;Port=$env:UGARIT_TEST_PORT;CAFile=$env:UGARIT_TEST_CA;UID=$env:UGARIT_TEST_USER;PWD=$env:UGARIT_TEST_PASSWORD"
$failures = 0
function Test-Same($What, $Wanted, $Got) {
    if ("$Wanted" -ceq "$Got") { Write-Output "ok   ${What}: $Got" }
    else { Write-Output "FAIL ${What}: $Got, but $Wanted was expected"; $script:failures++ }
}
$excel = New-Object -ComObject Excel.Application
try {
    $excel.Visible = $false
    $excel.DisplayAlerts = $false
    Write-Output "Excel $($excel.Version) build $($excel.Build)"
    $book = $excel.Workbooks.Add()
    function Get-Table($Sql) {
        $sheet = $book.Worksheets.Add()
        $list = $sheet.ListObjects.Add(0, $connection, $true, 1, $sheet.Range('A1'))
        $list.QueryTable.CommandText = $Sql
        [void]$list.QueryTable.Refresh($false)
        $list
    }
    $orders = Get-Table 'SELECT * FROM sales.orders ORDER BY id'
    Test-Same 'orders' 1000 $orders.ListRows.Count
    Test-Same 'their columns' 'id,customer_id,employee_id,ordered,status' (($orders.ListColumns | ForEach-Object Name) -join ',')
    $sheet = $book.Worksheets.Add()
    $dates = $sheet.QueryTables.Add($connection, $sheet.Range('A1'), 'SELECT o.ordered, c.created_at FROM sales.orders o JOIN sales.customers c ON c.id = o.customer_id')
    [void]$dates.Refresh($false)
    Test-Same 'dates are dates' 'DateTime DateTime' ((2, 2), (2, 1) | ForEach-Object { $sheet.Cells($_[0], $_[1]).Value(10).GetType().Name })
    $items = Get-Table 'SELECT order_id, quantity, unit_price, quantity * unit_price AS total FROM sales.order_items'
    Test-Same 'order items' 2000 $items.ListRows.Count
    Test-Same 'the sum of a DECIMAL column' 1232754 $excel.WorksheetFunction.Sum($items.ListColumns.Item(4).DataBodyRange)
    $people = Get-Table "SELECT name, salary, hired FROM hr.employees WHERE name LIKE 'A%' ORDER BY name"
    Test-Same 'a name' 'Anna Haddad' ($people.ListColumns.Item(1).DataBodyRange.Value2 | Where-Object { $_ -eq 'Anna Haddad' } | Select-Object -First 1)
    $letters = Get-Table "SELECT 'Müller سوق €' AS word, 1.5 AS part, 7 AS number, NULL AS nothing"
    Test-Same 'letters' 'Müller سوق €' $letters.DataBodyRange.Cells(1, 1).Value2
    Test-Same 'a number' 8.5 ($letters.DataBodyRange.Cells(1, 2).Value2 + $letters.DataBodyRange.Cells(1, 3).Value2)
    Test-Same 'NULL is an empty cell' '' $letters.DataBodyRange.Cells(1, 4).Value2

    $cache = $book.PivotCaches().Create(2)
    $cache.Connection = $connection
    $cache.CommandType = 2
    $cache.CommandText = 'SELECT c.country, i.quantity FROM sales.customers c JOIN sales.orders o ON o.customer_id = c.id JOIN sales.order_items i ON i.order_id = o.id'
    $sheet = $book.Worksheets.Add()
    $pivot = $cache.CreatePivotTable($sheet.Range('A3'), 'units')
    $pivot.PivotFields('country').Orientation = 1
    [void]$pivot.AddDataField($pivot.PivotFields('quantity'), 'units sold', -4157)
    $units = Get-Table 'SELECT SUM(quantity) AS n FROM sales.order_items'
    Test-Same 'a pivot table' $units.DataBodyRange.Cells(1, 1).Value2 $pivot.GetPivotData('units sold').Value2
    Test-Same 'its countries' 6 $pivot.PivotFields('country').PivotItems().Count
    $book.Close($false)
} finally {
    $excel.Quit()
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($excel)
}
if ($failures) { Write-Output "$failures checks failed"; exit 1 }
Write-Output 'All checks with Excel passed'
