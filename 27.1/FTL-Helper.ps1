# Process events are raised on thread-pool threads that have no PowerShell
# runspace, so the handlers must be compiled .NET code, not script blocks.
if (-not ('FtlProcessRunner' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.IO;
using System.Threading;

public static class FtlProcessRunner
{
    public static int Run(ProcessStartInfo psi, byte[] stdinBytes)
    {
        using (Process proc = new Process())
        using (ManualResetEvent exitEvent = new ManualResetEvent(false))
        {
            proc.StartInfo = psi;
            proc.EnableRaisingEvents = true;
            proc.OutputDataReceived += (s, e) =>
            {
                if (!string.IsNullOrWhiteSpace(e.Data)) Console.WriteLine(e.Data);
            };
            proc.ErrorDataReceived += (s, e) =>
            {
                if (!string.IsNullOrWhiteSpace(e.Data)) Console.WriteLine("Error: " + e.Data);
            };
            proc.Exited += (s, e) => exitEvent.Set();

            try
            {
                proc.Start();
                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();
                try
                {
                    Stream stdin = proc.StandardInput.BaseStream;
                    stdin.Write(stdinBytes, 0, stdinBytes.Length);
                    stdin.Flush();
                }
                catch (IOException)
                {
                    // The launcher exited before reading the key; its exit code reports why.
                }
                finally
                {
                    try { proc.StandardInput.Close(); } catch (IOException) { }
                }
            }
            finally
            {
                Array.Clear(stdinBytes, 0, stdinBytes.Length);
            }

            exitEvent.WaitOne();
            // Ensures the asynchronous stdout/stderr readers have been drained.
            proc.WaitForExit();
            return proc.ExitCode;
        }
    }
}
'@
}

function New-ProtectionKey {
    [CmdletBinding()]
    param([int]$Length = 64)

    $keyBytes = New-Object byte[] $Length
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($keyBytes) } finally { $rng.Dispose() }

    # The comma prevents PowerShell from unrolling the array. The caller owns
    # the key and must clear it with [Array]::Clear when finished.
    return ,$keyBytes
}

function Get-KeyStdinBytes {
    # Returns ASCII(Base64(key) + "`n") as bytes for FTToolsLauncher --use-stdin-key.
    # Built from a char array, so no Base64 string of the key is ever created.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [byte[]] $Key
    )

    $chars = $null
    $bytes = $null
    try {
        $chars = New-Object char[] ([int]([Math]::Ceiling($Key.Length / 3.0) * 4))
        $written = [Convert]::ToBase64CharArray($Key, 0, $Key.Length, $chars, 0)

        $bytes = New-Object byte[] ($written + 1)
        for ($i = 0; $i -lt $written; $i++) { $bytes[$i] = [byte]$chars[$i] }
        $bytes[$written] = 10

        $result = $bytes
        $bytes = $null   # ownership passes to the caller
        return ,$result
    }
    finally {
        if ($null -ne $chars) { [Array]::Clear($chars, 0, $chars.Length) }
        if ($null -ne $bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
    }
}

function Protect-Data {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [char[]] $Chars,

        # The caller owns this array and clears it. It is not cleared here, so
        # one key can protect several values.
        [Parameter(Mandatory = $true)]
        [byte[]] $Key
    )

    $aesKey = $null
    $hmacKey = $null
    $plainBytes = $null
    $aes = $null
    $hmac = $null

    try {
        if ($Key.Length -ne 64) {
            throw 'The launcher key must be exactly 64 bytes.'
        }

        $aesKey = New-Object byte[] 32
        $hmacKey = New-Object byte[] 32
        [Buffer]::BlockCopy($Key, 0, $aesKey, 0, 32)
        [Buffer]::BlockCopy($Key, 32, $hmacKey, 0, 32)

        # Encode the mutable character array directly; do not create a string.
        $plainBytes = [System.Text.Encoding]::UTF8.GetBytes(
            $Chars, 0, $Chars.Length
        )

        $aes = [Security.Cryptography.Aes]::Create()
        $aes.Key = $aesKey
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
        $aes.GenerateIV()

        $encryptor = $aes.CreateEncryptor()
        try {
            $ciphertext = $encryptor.TransformFinalBlock(
                $plainBytes, 0, $plainBytes.Length
            )
        }
        finally {
            $encryptor.Dispose()
        }

        # Launcher format: Base64(IV || ciphertext || HMAC-SHA256)
        $iv = $aes.IV
        $data = [byte[]]([Array]::CreateInstance(
            [byte], $iv.Length + $ciphertext.Length
        ))
        [Buffer]::BlockCopy($iv, 0, $data, 0, $iv.Length)
        [Buffer]::BlockCopy(
            $ciphertext, 0, $data, $iv.Length, $ciphertext.Length
        )

        # HMAC.Create() is obsolete on modern .NET; construct directly.
        $hmac = New-Object Security.Cryptography.HMACSHA256 (,$hmacKey)
        $tag = $hmac.ComputeHash($data)

        $result = [byte[]]([Array]::CreateInstance(
            [byte], $data.Length + $tag.Length
        ))
        [Buffer]::BlockCopy($data, 0, $result, 0, $data.Length)
        [Buffer]::BlockCopy($tag, 0, $result, $data.Length, $tag.Length)

        return [Convert]::ToBase64String($result)
    }
    finally {
        if ($null -ne $Chars) {
            [Array]::Clear($Chars, 0, $Chars.Length)
        }
        if ($null -ne $plainBytes) {
            [Array]::Clear($plainBytes, 0, $plainBytes.Length)
        }
        if ($null -ne $aesKey) {
            [Array]::Clear($aesKey, 0, $aesKey.Length)
        }
        if ($null -ne $hmacKey) {
            [Array]::Clear($hmacKey, 0, $hmacKey.Length)
        }
        if ($null -ne $aes) {
            $aes.Dispose()
        }
        if ($null -ne $hmac) {
            $hmac.Dispose()
        }
    }
}

function Invoke-FTL {
    # Generates a one-time key, encrypts the given secrets with it, writes
    # props.txt into $WorkingDirectory, starts FTToolsLauncher with
    # --use-stdin-key -paramfile props.txt, sends the key over stdin, waits for
    # the launcher and returns its exit code.
    #
    # -Lines    plain "name=value" property lines.
    # -Secrets  hashtable of property name -> char[] plaintext. Each value is
    #           encrypted and written as "name=<encrypted>" (empty value when the
    #           array is empty). The char arrays are cleared by this function.
    #
    # The key never leaves this function: it is cleared as soon as the stdin
    # payload is built, and the stdin bytes are cleared right after the write.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $ExePath,

        [Parameter(Mandatory = $true)]
        [string] $WorkingDirectory,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]] $Lines,

        [Parameter(Mandatory = $true)]
        [hashtable] $Secrets
    )

    $keyBytes = $null
    $stdinBytes = $null

    try {
        if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
            throw "The file [$ExePath] does not exist!"
        }

        $keyBytes = New-ProtectionKey

        $all = New-Object System.Collections.Generic.List[string]
        foreach ($line in $Lines) { $all.Add($line) }

        foreach ($name in @($Secrets.Keys)) {
            $chars = $Secrets[$name]
            $encrypted = ''
            if ($null -ne $chars -and $chars.Length -gt 0) {
                $encrypted = Protect-Data -Chars $chars -Key $keyBytes
            }
            $all.Add("$name=$encrypted")
        }

        $propsPath = Join-Path $WorkingDirectory 'props.txt'
        [IO.File]::WriteAllLines(
            $propsPath, $all.ToArray(), (New-Object System.Text.UTF8Encoding($false))
        )

        $stdinBytes = Get-KeyStdinBytes -Key $keyBytes
        [Array]::Clear($keyBytes, 0, $keyBytes.Length)

        Write-Host "$ExePath --use-stdin-key -paramfile props.txt"
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $ExePath
        $psi.Arguments = '--use-stdin-key -paramfile props.txt'
        $psi.WorkingDirectory = $WorkingDirectory
        $psi.UseShellExecute = $false
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true

        # Clears $stdinBytes after writing it to the launcher.
        return [FtlProcessRunner]::Run($psi, $stdinBytes)
    }
    finally {
        if ($null -ne $keyBytes) { [Array]::Clear($keyBytes, 0, $keyBytes.Length) }
        if ($null -ne $stdinBytes) { [Array]::Clear($stdinBytes, 0, $stdinBytes.Length) }
        foreach ($name in @($Secrets.Keys)) {
            $chars = $Secrets[$name]
            if ($chars -is [char[]]) { [Array]::Clear($chars, 0, $chars.Length) }
        }
    }
}
