param([Parameter(Mandatory)] [string] $OutputDirectory)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
New-Item -ItemType Directory -Force $OutputDirectory | Out-Null
$sizes = @(16, 20, 24, 32, 48, 64, 128, 256)

function New-IconFrame([int] $Size, [bool] $Connected) {
    $bitmap = [Drawing.Bitmap]::new($Size, $Size, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    $shape = [Drawing.Drawing2D.GraphicsPath]::new()
    $fill = [Drawing.SolidBrush]::new([Drawing.ColorTranslator]::FromHtml($(if ($Connected) { '#B9F59E' } else { '#263847' })))
    $ink = [Drawing.Pen]::new([Drawing.ColorTranslator]::FromHtml($(if ($Connected) { '#172D21' } else { '#B9F59E' })), 8)
    $png = [IO.MemoryStream]::new()
    try {
        $graphics.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $graphics.ScaleTransform($Size / 100.0, $Size / 100.0)
        $shape.AddArc(6, 6, 32, 32, 180, 90)
        $shape.AddArc(62, 6, 32, 32, 270, 90)
        $shape.AddArc(62, 62, 32, 32, 0, 90)
        $shape.AddArc(6, 62, 32, 32, 90, 90)
        $shape.CloseFigure()
        $graphics.FillPath($fill, $shape)
        $ink.StartCap = [Drawing.Drawing2D.LineCap]::Round
        $ink.EndCap = [Drawing.Drawing2D.LineCap]::Round
        $ink.LineJoin = [Drawing.Drawing2D.LineJoin]::Round
        $graphics.DrawLine($ink, 31, 69, 68, 32)
        $head = [Drawing.Point[]]@([Drawing.Point]::new(44, 32), [Drawing.Point]::new(68, 32), [Drawing.Point]::new(68, 56))
        $graphics.DrawLines($ink, $head)
        $bitmap.Save($png, [Drawing.Imaging.ImageFormat]::Png)
        return ,$png.ToArray()
    }
    finally {
        $png.Dispose()
        $ink.Dispose()
        $fill.Dispose()
        $shape.Dispose()
        $graphics.Dispose()
        $bitmap.Dispose()
    }
}

function New-AppIcon([string] $Name, [bool] $Connected) {
    $frames = foreach ($size in $sizes) {
        [pscustomobject]@{ Size = $size; Data = (New-IconFrame $size $Connected) }
    }
    $path = Join-Path $OutputDirectory $Name
    $writer = [IO.BinaryWriter]::new([IO.File]::Create($path))
    try {
        $writer.Write([uint16]0)
        $writer.Write([uint16]1)
        $writer.Write([uint16]$frames.Count)
        $offset = 6 + 16 * $frames.Count
        foreach ($frame in $frames) {
            $writer.Write([byte]($frame.Size % 256))
            $writer.Write([byte]($frame.Size % 256))
            $writer.Write([uint16]0)
            $writer.Write([uint16]1)
            $writer.Write([uint16]32)
            $writer.Write([uint32]$frame.Data.Length)
            $writer.Write([uint32]$offset)
            $offset += $frame.Data.Length
        }
        foreach ($frame in $frames) { $writer.Write([byte[]]$frame.Data) }
    }
    finally { $writer.Dispose() }
}

New-AppIcon 'ProxyRey.ico' $true
New-AppIcon 'ProxyRey-Idle.ico' $false
