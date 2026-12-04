Add-Type -AssemblyName System.Drawing

function New-IconPng([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap($size, $size)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $pad = [int]($size * 0.03)
    $r = [int]($size * 0.22)
    $rect = New-Object System.Drawing.Rectangle($pad, $pad, ($size - 2*$pad), ($size - 2*$pad))
    $d = $r * 2
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $path.AddArc($rect.X, $rect.Y, $d, $d, 180, 90)
    $path.AddArc($rect.Right - $d, $rect.Y, $d, $d, 270, 90)
    $path.AddArc($rect.Right - $d, $rect.Bottom - $d, $d, $d, 0, 90)
    $path.AddArc($rect.X, $rect.Bottom - $d, $d, $d, 90, 90)
    $path.CloseFigure()

    $c1 = [System.Drawing.Color]::FromArgb(255, 124, 92, 255)
    $c2 = [System.Drawing.Color]::FromArgb(255, 86, 190, 255)
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect, $c1, $c2, 45.0)
    $g.FillPath($brush, $path)

    $bw = [int]($size * 0.54)
    $bh = [int]($size * 0.36)
    $bx = [int](($size - $bw) / 2)
    $by = [int]($size * 0.28)
    $br = [int]($size * 0.09)
    $bp = New-Object System.Drawing.Drawing2D.GraphicsPath
    $bd = $br * 2
    $bp.AddArc($bx, $by, $bd, $bd, 180, 90)
    $bp.AddArc($bx + $bw - $bd, $by, $bd, $bd, 270, 90)
    $bp.AddArc($bx + $bw - $bd, $by + $bh - $bd, $bd, $bd, 0, 90)
    $bp.AddArc($bx, $by + $bh - $bd, $bd, $bd, 90, 90)
    $bp.CloseFigure()
    $white = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::White)
    $g.FillPath($white, $bp)

    $pts = @(
        (New-Object System.Drawing.PointF(($bx + $bw*0.26), ($by + $bh - 1))),
        (New-Object System.Drawing.PointF(($bx + $bw*0.18), ($by + $bh + $size*0.11))),
        (New-Object System.Drawing.PointF(($bx + $bw*0.44), ($by + $bh - 1)))
    )
    $g.FillPolygon($white, $pts)

    $dot = [Math]::Max(2, [int]($size * 0.045))
    $dy = [int]($by + $bh/2 - $dot/2)
    for ($i = 0; $i -lt 3; $i++) {
        $dx = [int]($bx + $bw*0.26 + $i * $bw * 0.17)
        $g.FillEllipse($brush, $dx, $dy, $dot, $dot)
    }

    $g.Dispose()
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    return $ms.ToArray()
}

$sizes = @(16, 24, 32, 48, 64, 128, 256)
$datas = @()
foreach ($s in $sizes) { $datas += ,(New-IconPng $s) }

$ms = New-Object System.IO.MemoryStream
$bw2 = New-Object System.IO.BinaryWriter($ms)
$bw2.Write([UInt16]0); $bw2.Write([UInt16]1); $bw2.Write([UInt16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $s = $sizes[$i]
    $w = if ($s -ge 256) { 0 } else { $s }
    $bw2.Write([Byte]$w); $bw2.Write([Byte]$w)
    $bw2.Write([Byte]0); $bw2.Write([Byte]0)
    $bw2.Write([UInt16]1); $bw2.Write([UInt16]32)
    $bw2.Write([UInt32]$datas[$i].Length)
    $bw2.Write([UInt32]$offset)
    $offset += $datas[$i].Length
}
foreach ($d in $datas) { $bw2.Write($d) }
$bw2.Flush()
[IO.File]::WriteAllBytes("D:\Desktop\SkyChatCapture\_src\app.ico", $ms.ToArray())
$bw2.Close()
Write-Host ("ICO bytes=" + $ms.Length + " entries=" + $sizes.Count)
