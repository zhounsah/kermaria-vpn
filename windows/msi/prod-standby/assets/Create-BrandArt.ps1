$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$out = $PSScriptRoot

function Save-Png([int]$width, [int]$height, [string]$name, [scriptblock]$paint) {
    $bitmap = [Drawing.Bitmap]::new($width, $height)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
        & $paint $graphics
        $bitmap.Save((Join-Path $out $name), [Drawing.Imaging.ImageFormat]::Png)
    } finally {
        $graphics.Dispose()
        $bitmap.Dispose()
    }
}

function Draw-Mark([Drawing.Graphics]$graphics, [int]$x, [int]$y, [int]$size) {
    $white = [Drawing.SolidBrush]::new([Drawing.Color]::White)
    $blue = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(8,114,206))
    try {
        $points = [Drawing.PointF[]]@(
            [Drawing.PointF]::new($x, $y + $size),
            [Drawing.PointF]::new($x + $size/2, $y),
            [Drawing.PointF]::new($x + $size, $y + $size),
            [Drawing.PointF]::new($x + $size*0.73, $y + $size),
            [Drawing.PointF]::new($x + $size/2, $y + $size*0.54),
            [Drawing.PointF]::new($x + $size*0.27, $y + $size)
        )
        $graphics.FillPolygon($white, $points)
        $graphics.FillRectangle($blue, $x + $size*0.37, $y + $size*0.82, $size*0.26, $size*0.08)
    } finally {
        $white.Dispose()
        $blue.Dispose()
    }
}

Save-Png 493 312 'dialog.png' {
    param($g)
    $g.Clear([Drawing.Color]::White)
    $brand = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(8,114,206))
    $deep = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(10,72,145))
    $white = [Drawing.SolidBrush]::new([Drawing.Color]::White)
    $font = [Drawing.Font]::new('Segoe UI Semibold', 14)
    $small = [Drawing.Font]::new('Segoe UI', 10)
    try {
        $g.FillRectangle($brand, 0, 0, 165, 312)
        $g.FillPolygon($deep, [Drawing.PointF[]]@([Drawing.PointF]::new(0, 312), [Drawing.PointF]::new(165, 170), [Drawing.PointF]::new(165, 312)))
        Draw-Mark $g 48 83 69
        $g.DrawString('KERMARIA', $font, $white, 18, 204)
        $g.DrawString('VPN · CLIENT PASSIF', $small, $white, 18, 234)
    } finally {
        $brand.Dispose(); $deep.Dispose(); $white.Dispose(); $font.Dispose(); $small.Dispose()
    }
}

Save-Png 493 58 'banner.png' {
    param($g)
    $g.Clear([Drawing.Color]::White)
    $brand = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(8,114,206))
    try {
        $g.FillRectangle($brand, 425, 0, 68, 58)
        Draw-Mark $g 445 12 28
    } finally { $brand.Dispose() }
}
