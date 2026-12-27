param([Parameter(Mandatory)][string]$OutputDirectory)

# Produces the Windows icon, wizard images and publisher details from the committed artwork.
# Every build derives them again, so a new Config/IconArtwork.png needs no extra step on Windows.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$root = Split-Path -Parent $PSScriptRoot
$OutputDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$null = [IO.Directory]::CreateDirectory($OutputDirectory)

function New-Canvas([int]$Width, [int]$Height) {
    [Drawing.Bitmap]::new($Width, $Height, [Drawing.Imaging.PixelFormat]::Format32bppPArgb)
}

function Open-Graphics([Drawing.Image]$Image) {
    $graphics = [Drawing.Graphics]::FromImage($Image)
    $graphics.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $graphics.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $graphics.CompositingQuality = [Drawing.Drawing2D.CompositingQuality]::HighQuality
    $graphics.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $graphics
}

function Add-Image($Graphics, [Drawing.Image]$Image, [Drawing.RectangleF]$Target, [Drawing.Imaging.ColorMatrix]$Colors) {
    $attributes = [Drawing.Imaging.ImageAttributes]::new()
    try {
        # Without tiling, bicubic sampling fades the outer pixels into a translucent border.
        $attributes.SetWrapMode([Drawing.Drawing2D.WrapMode]::TileFlipXY)
        if ($Colors) { $attributes.SetColorMatrix($Colors) }
        $Graphics.DrawImage($Image, [Drawing.Rectangle]::Round($Target), 0, 0, $Image.Width, $Image.Height,
            [Drawing.GraphicsUnit]::Pixel, $attributes)
    }
    finally { $attributes.Dispose() }
}

function Resize-Square([Drawing.Image]$Image, [int]$Size) {
    # Halving first keeps detail that a single bicubic pass would skip at large reductions.
    $current = $Image
    while ($current.Width -gt 2 * $Size) {
        $half = [int][Math]::Ceiling($current.Width / 2)
        $next = New-Canvas $half $half
        $graphics = Open-Graphics $next
        try { Add-Image $graphics $current ([Drawing.RectangleF]::new(0, 0, $half, $half)) $null }
        finally { $graphics.Dispose() }
        if ($current -ne $Image) { $current.Dispose() }
        $current = $next
    }
    $result = New-Canvas $Size $Size
    $graphics = Open-Graphics $result
    try { Add-Image $graphics $current ([Drawing.RectangleF]::new(0, 0, $Size, $Size)) $null }
    finally { $graphics.Dispose() }
    if ($current -ne $Image) { $current.Dispose() }
    $result
}

function Get-ArgbBytes([Drawing.Bitmap]$Bitmap) {
    $rectangle = [Drawing.Rectangle]::new(0, 0, $Bitmap.Width, $Bitmap.Height)
    $data = $Bitmap.LockBits($rectangle, [Drawing.Imaging.ImageLockMode]::ReadOnly, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
    try {
        $stride = $Bitmap.Width * 4
        $bytes = [byte[]]::new($stride * $Bitmap.Height)
        for ($row = 0; $row -lt $Bitmap.Height; $row++) {
            [Runtime.InteropServices.Marshal]::Copy([IntPtr]::Add($data.Scan0, $row * $data.Stride), $bytes, $row * $stride, $stride)
        }
        $bytes
    }
    finally { $Bitmap.UnlockBits($data) }
}

function Get-PngBytes([Drawing.Image]$Image) {
    $stream = [IO.MemoryStream]::new()
    try {
        $Image.Save($stream, [Drawing.Imaging.ImageFormat]::Png)
        $stream.ToArray()
    }
    finally { $stream.Dispose() }
}

function Get-DibBytes([Drawing.Bitmap]$Bitmap) {
    # Icon images below 256 pixels stay classic bottom-up DIBs for every resource compiler and shell view.
    $width = $Bitmap.Width
    $height = $Bitmap.Height
    $pixels = Get-ArgbBytes $Bitmap
    $maskStride = [int]([Math]::Ceiling($width / 32) * 4)
    $stream = [IO.MemoryStream]::new()
    $writer = [IO.BinaryWriter]::new($stream)
    try {
        $writer.Write([int]40)
        $writer.Write([int]$width)
        $writer.Write([int]($height * 2))
        $writer.Write([int16]1)
        $writer.Write([int16]32)
        $writer.Write([int]0)
        $writer.Write([int]($pixels.Length + $maskStride * $height))
        $writer.Write([int]0)
        $writer.Write([int]0)
        $writer.Write([int]0)
        $writer.Write([int]0)
        for ($row = $height - 1; $row -ge 0; $row--) { $writer.Write($pixels, $row * $width * 4, $width * 4) }
        $writer.Write([byte[]]::new($maskStride * $height))
        $writer.Flush()
        $stream.ToArray()
    }
    finally { $writer.Dispose() }
}

function Set-ContentIfChanged([string]$Path, [byte[]]$Bytes) {
    # Unchanged timestamps let Cargo and the resource compilers skip work on repeated builds.
    if ((Test-Path -LiteralPath $Path -PathType Leaf) -and
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($Path)) -ceq [Convert]::ToBase64String($Bytes)) { return }
    [IO.File]::WriteAllBytes($Path, $Bytes)
}

function New-WizardImage([Drawing.Image]$Icon, [int]$Width, [int]$Height, [single]$ShadowOpacity) {
    $canvas = New-Canvas $Width $Height
    $graphics = Open-Graphics $canvas
    try {
        # Leave the canvas transparent so Setup and Uninstall use the actual page colour.
        $size = [int][Math]::Round($Width * 0.58)
        $iconLeft = ($Width - $size) / 2
        $iconTop = $Height * 0.22 - $size / 2
        $image = Resize-Square $Icon $size
        try {
            # Upscaling a small black silhouette gives a soft shadow without a blur filter.
            $blur = Resize-Square $image ([Math]::Max(8, [int]($size / 10)))
            try {
                $shadow = [Drawing.Imaging.ColorMatrix]::new()
                $shadow.Matrix00 = 0
                $shadow.Matrix11 = 0
                $shadow.Matrix22 = 0
                $shadow.Matrix33 = $ShadowOpacity
                $spread = $size * 0.04
                $target = [Drawing.RectangleF]::new($iconLeft - $spread, $iconTop + $size * 0.05, $size + 2 * $spread, $size + 2 * $spread)
                Add-Image $graphics $blur $target $shadow
            }
            finally { $blur.Dispose() }
            Add-Image $graphics $image ([Drawing.RectangleF]::new($iconLeft, $iconTop, $size, $size)) $null
        }
        finally { $image.Dispose() }
    }
    finally { $graphics.Dispose() }
    $canvas
}

function Write-WizardMask([string]$Theme, [string]$Surface, [single]$Gain) {
    # Turn the existing orbit into a neutral overlay. Its transparent areas
    # reveal the user's accent at run time, with no change to the logo.
    $source = [Drawing.Bitmap]::FromFile((Join-Path $root "Sources\VPNRouterWindowsInstaller\Flow-$Theme.png"))
    try {
        $canvas = New-Canvas $source.Width $source.Height
        $graphics = Open-Graphics $canvas
        try {
            $background = [Drawing.ColorTranslator]::FromHtml($Surface)
            $base = $source.GetPixel(0, 0)
            $matrix = [Drawing.Imaging.ColorMatrix]::new()
            $matrix.Matrix00 = $matrix.Matrix11 = $matrix.Matrix22 = $matrix.Matrix33 = 0
            $matrix.Matrix40 = $background.R / 255
            $matrix.Matrix41 = $background.G / 255
            $matrix.Matrix42 = $background.B / 255
            # Opacity is one at the background luminance, dropping towards
            # black on the light image and towards white on the dark image.
            $matrix.Matrix03 = 0.30 * $Gain
            $matrix.Matrix13 = 0.59 * $Gain
            $matrix.Matrix23 = 0.11 * $Gain
            $matrix.Matrix43 = 1 - ($matrix.Matrix03 * $base.R + $matrix.Matrix13 * $base.G + $matrix.Matrix23 * $base.B) / 255
            Add-Image $graphics $source ([Drawing.RectangleF]::new(0, 0, $source.Width, $source.Height)) $matrix
            if ($Theme -eq 'dark') {
                # Preserve the white centres of luminous nodes above the accent.
                $matrix.Matrix40 = $matrix.Matrix41 = $matrix.Matrix42 = 1
                $matrix.Matrix03 = 4
                $matrix.Matrix13 = $matrix.Matrix23 = 0
                $matrix.Matrix43 = -3
                Add-Image $graphics $source ([Drawing.RectangleF]::new(0, 0, $source.Width, $source.Height)) $matrix
            }
            Set-ContentIfChanged (Join-Path $OutputDirectory "Orbit-$Theme.png") (Get-PngBytes $canvas)
        }
        finally { $graphics.Dispose(); $canvas.Dispose() }
    }
    finally { $source.Dispose() }
}

$artwork = [Drawing.Bitmap]::FromFile((Join-Path $root 'Config\IconArtwork.png'))
try {
    if ($artwork.Width -ne $artwork.Height) { throw 'Config\IconArtwork.png должен быть квадратным.' }

    # The shell picks the closest of these sizes for lists, Start, the taskbar and Explorer views.
    $entries = foreach ($size in 16, 20, 24, 32, 40, 48, 64, 96, 128, 256) {
        $image = Resize-Square $artwork $size
        try {
            if ($size -eq 256) { , (Get-PngBytes $image) } else { , (Get-DibBytes $image) }
        }
        finally { $image.Dispose() }
    }
    $sizes = 16, 20, 24, 32, 40, 48, 64, 96, 128, 256
    $stream = [IO.MemoryStream]::new()
    $writer = [IO.BinaryWriter]::new($stream)
    try {
        $writer.Write([int16]0)
        $writer.Write([int16]1)
        $writer.Write([int16]$sizes.Count)
        $offset = 6 + 16 * $sizes.Count
        for ($index = 0; $index -lt $sizes.Count; $index++) {
            $dimension = [byte]($sizes[$index] % 256)
            $writer.Write($dimension)
            $writer.Write($dimension)
            $writer.Write([byte]0)
            $writer.Write([byte]0)
            $writer.Write([int16]1)
            $writer.Write([int16]32)
            $writer.Write([int]$entries[$index].Length)
            $writer.Write([int]$offset)
            $offset += $entries[$index].Length
        }
        foreach ($entry in $entries) { $writer.Write([byte[]]$entry) }
        $writer.Flush()
        Set-ContentIfChanged (Join-Path $OutputDirectory 'AppIcon.ico') $stream.ToArray()
    }
    finally { $writer.Dispose() }

    # Inno Setup picks the image closest to the wizard's size at the current display scale.
    foreach ($size in 58, 77, 97, 116, 124, 143, 159) {
        # Inno's header bitmap touches the right edge. Keep padding inside the asset.
        $inset = [int][Math]::Round($size * 0.15)
        $side = $size - 2 * $inset
        $image = Resize-Square $artwork $side
        $tile = New-Canvas $size $size
        $graphics = Open-Graphics $tile
        try {
            $graphics.DrawImageUnscaled($image, $inset, $inset)
            Set-ContentIfChanged (Join-Path $OutputDirectory "WizardSmall-$size.png") (Get-PngBytes $tile)
        }
        finally { $graphics.Dispose(); $tile.Dispose(); $image.Dispose() }
    }
    $themes = @(
        @{ Name = 'WizardLight'; Shadow = 0.16 }
        @{ Name = 'WizardDark'; Shadow = 0.32 }
    )
    foreach ($theme in $themes) {
        foreach ($width in 202, 269, 336, 430, 534) {
            # Inno keeps the wizard image area at 164:314.
            $height = [int][Math]::Round($width * 314 / 164)
            $image = New-WizardImage $artwork $width $height $theme.Shadow
            try { Set-ContentIfChanged (Join-Path $OutputDirectory "$($theme.Name)-$width.png") (Get-PngBytes $image) }
            finally { $image.Dispose() }
        }
    }
}
finally { $artwork.Dispose() }

Write-WizardMask 'light' '#f8f9fb' 1.7
Write-WizardMask 'dark' '#1f2125' -1.35

$appInfo = [xml][IO.File]::ReadAllText((Join-Path $root 'Config\AppInfo.plist'))
$publisher = 'Андрей Ширнин'
$copyright = "© 2026 $publisher"
$url = 'https://github.com/and-sheera/commutator'
[pscustomobject]@{
    Directory = $OutputDirectory
    Icon = Join-Path $OutputDirectory 'AppIcon.ico'
    Product = 'Коммутатор'
    Publisher = $publisher
    Copyright = $copyright
    Url = $url
    Version = [version]$appInfo.SelectSingleNode("/plist/dict/key[.='CFBundleShortVersionString']/following-sibling::string[1]").InnerText
    InnoDefines = @("/DBrandingDir=$OutputDirectory", "/DAppPublisher=$publisher", "/DAppCopyright=$copyright", "/DAppUrl=$url")
}
