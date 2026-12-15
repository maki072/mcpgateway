# mcpwin analyzer: parses PowerShell text with the real PowerShell parser and reports what it would do.
# It never executes the text. Protocol: one base64(UTF-8) line in, one JSON line out.
$ErrorActionPreference = 'Stop'
$utf8 = New-Object Text.UTF8Encoding $false
$in = New-Object IO.StreamReader([Console]::OpenStandardInput(), $utf8)
$out = New-Object IO.StreamWriter([Console]::OpenStandardOutput(), $utf8)
$out.AutoFlush = $true
$win = ([string]$env:windir).TrimEnd('\').ToLower()
$cache = @{}

function Test-Sys([string]$p) { return ($p -and $p.ToLower().StartsWith($win + '\')) }

function Resolve-Cmd([string]$name) {
  if ($cache.ContainsKey($name)) { return $cache[$name] }
  $r = @{ resolved = ''; kind = 'Unknown'; sys = $false; module = '' }
  if ($name -match '^[A-Za-z0-9_.]+\\[A-Za-z0-9_-]+$' -and $name -notmatch '^\.') {
    $r.kind = 'Qualified'   # Module\Command: hides the real name from proxies and lists
  } elseif ($name -match '[\\/:]') {
    $r.kind = 'Path'
    $r.resolved = ([IO.Path]::GetFileName($name) -replace '\.(exe|com|bat|cmd)$', '').ToLower()
  } elseif ($name -eq '?' -or $name -notmatch '[*?\[\]]') {
    $c = $null
    $look = $name
    if ($name -eq '?') { $look = 'Where-Object' }
    try { $c = Get-Command -Name $look -ErrorAction SilentlyContinue | Select-Object -First 1 } catch {}
    $n = 0
    while ($c -and $c.CommandType -eq 'Alias' -and $n -lt 5) { $c = $c.ResolvedCommand; $n++ }
    if ($c) {
      $r.kind = [string]$c.CommandType
      $r.resolved = [string]$c.Name
      if ($c.CommandType -eq 'Application') {
        $r.resolved = ($c.Name -replace '\.(exe|com|bat|cmd)$', '').ToLower()
        $r.sys = Test-Sys $c.Source
      } else {
        $r.module = [string]$c.ModuleName
        $base = ''
        if ($c.Module) { $base = [string]$c.Module.ModuleBase }
        if (-not $base -and $c.DLL) { $base = [string]$c.DLL }
        $r.sys = ($r.module -like 'Microsoft.PowerShell.*') -or (Test-Sys $base)
      }
    }
  }
  $cache[$name] = $r
  return $r
}

function Add-Arg($list, $e, $consts) {
  $t = $e.GetType().Name
  switch ($t) {
    'CommandParameterAst' {
      [void]$list.Add(@{ t = 'param'; v = '-' + $e.ParameterName })
      if ($e.Argument) { Add-Arg $list $e.Argument $consts }
    }
    'StringConstantExpressionAst' { [void]$list.Add(@{ t = 'str'; v = [string]$e.Value }) }
    'ExpandableStringExpressionAst' { [void]$list.Add(@{ t = 'xstr'; v = [string]$e.Value }) }
    'ScriptBlockExpressionAst' { [void]$list.Add(@{ t = 'block'; v = '' }) }
    'VariableExpressionAst' {
      $n = $e.VariablePath.UserPath.ToLower()
      if ($e.Splatted) { [void]$list.Add(@{ t = 'splat'; v = $e.Extent.Text }) }
      elseif ($consts.ContainsKey($n) -and $null -ne $consts[$n]) { [void]$list.Add(@{ t = 'str'; v = [string]$consts[$n] }) }
      else { [void]$list.Add(@{ t = 'var'; v = $e.Extent.Text }) }
    }
    default {
      $x = $e.Extent.Text
      if ($x.Length -gt 400) { $x = $x.Substring(0, 400) }
      [void]$list.Add(@{ t = 'expr'; v = $x })
    }
  }
}

# $PSDefaultParameterValues adds parameters to commands that the policy has already checked
function Test-Defaults($v) { return ($v.VariablePath.UserPath -replace '^.*:', '') -eq 'PSDefaultParameterValues' }

function Get-AssignKind($left) {
  while ($left -is [Management.Automation.Language.ConvertExpressionAst] -or $left -is [Management.Automation.Language.AttributedExpressionAst]) { $left = $left.Child }
  if ($left -is [Management.Automation.Language.VariableExpressionAst]) {
    if ($left.VariablePath.IsDriveQualified) { return 'drive' }
    if (Test-Defaults $left) { return 'defaults' }
    return 'var'
  }
  if ($left -is [Management.Automation.Language.ArrayLiteralAst]) {
    foreach ($el in $left.Elements) { if ((Get-AssignKind $el) -ne 'var') { return 'member' } }
    return 'var'
  }
  if ($left -is [Management.Automation.Language.IndexExpressionAst]) {
    if ($left.Target -is [Management.Automation.Language.VariableExpressionAst] -and -not $left.Target.VariablePath.IsDriveQualified -and -not (Test-Defaults $left.Target)) { return 'var' }
    return 'member'
  }
  return 'member'
}

function Analyze([string]$src) {
  $tokens = $null; $errs = $null
  $ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$tokens, [ref]$errs)
  $errors = New-Object Collections.ArrayList
  $commands = New-Object Collections.ArrayList
  $redirs = New-Object Collections.ArrayList
  $methods = New-Object Collections.ArrayList
  $types = New-Object Collections.ArrayList
  $assigns = New-Object Collections.ArrayList
  $drivevars = New-Object Collections.ArrayList
  $features = New-Object Collections.ArrayList
  foreach ($e in $errs) { [void]$errors.Add([string]$e.Message) }
  $all = @($ast.FindAll({ $true }, $true))

  # variables assigned exactly once from a string literal: lets "$f='C:\x'; Set-Content $f" be seen as a literal path
  $consts = @{}
  foreach ($n in $all) {
    if ($n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [Management.Automation.Language.VariableExpressionAst]) {
      $name = $n.Left.VariablePath.UserPath.ToLower()
      $val = $null
      if ($n.Operator -eq 'Equals' -and $n.Right -is [Management.Automation.Language.CommandExpressionAst] -and
          $n.Right.Expression -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Right.Redirections.Count -eq 0) {
        $val = [string]$n.Right.Expression.Value
      }
      if ($consts.ContainsKey($name)) { $consts[$name] = $null } else { $consts[$name] = $val }
    } elseif ($n -is [Management.Automation.Language.ForEachStatementAst]) {
      $consts[$n.Variable.VariablePath.UserPath.ToLower()] = $null
    } elseif ($n -is [Management.Automation.Language.UnaryExpressionAst] -and $n.Child -is [Management.Automation.Language.VariableExpressionAst]) {
      $consts[$n.Child.VariablePath.UserPath.ToLower()] = $null
    }
  }

  foreach ($n in $all) {
    switch ($n.GetType().Name) {
      'CommandAst' {
        $els = $n.CommandElements
        $first = $els[0]
        $c = @{ name = ''; resolved = ''; kind = 'Dynamic'; sys = $false; module = ''; op = [string]$n.InvocationOperator; args = (New-Object Collections.ArrayList) }
        $x = $n.Extent.Text
        if ($x.Length -gt 1000) { $x = $x.Substring(0, 1000) }
        $c.text = $x
        if ($first -is [Management.Automation.Language.StringConstantExpressionAst]) {
          $c.name = [string]$first.Value
          $r = Resolve-Cmd $c.name
          $c.resolved = $r.resolved; $c.kind = $r.kind; $c.sys = $r.sys; $c.module = $r.module
        } elseif ($first -is [Management.Automation.Language.ScriptBlockExpressionAst]) {
          $c.kind = 'Block'
        } else {
          $c.name = $first.Extent.Text
        }
        for ($i = 1; $i -lt $els.Count; $i++) { Add-Arg $c.args $els[$i] $consts }
        if ($n.Redirections.Count -gt 0) { }
        [void]$commands.Add($c)
      }
      'FileRedirectionAst' {
        $loc = $n.Location
        if ($loc -is [Management.Automation.Language.VariableExpressionAst] -and $loc.VariablePath.UserPath -eq 'null') { }
        elseif ($loc -is [Management.Automation.Language.StringConstantExpressionAst]) {
          if ($loc.Value -ne 'nul') { [void]$redirs.Add(@{ to = [string]$loc.Value; literal = $true; append = [bool]$n.Append }) }
        } else {
          $v = $null
          if ($loc -is [Management.Automation.Language.VariableExpressionAst]) { $v = $consts[$loc.VariablePath.UserPath.ToLower()] }
          if ($null -ne $v) { [void]$redirs.Add(@{ to = [string]$v; literal = $true; append = [bool]$n.Append }) }
          else { [void]$redirs.Add(@{ to = $loc.Extent.Text; literal = $false; append = [bool]$n.Append }) }
        }
      }
      'InvokeMemberExpressionAst' {
        $m = @{ name = '<dynamic>'; static = [bool]$n.Static; type = '' }
        if ($n.Member -is [Management.Automation.Language.StringConstantExpressionAst]) { $m.name = [string]$n.Member.Value }
        if ($n.Expression -is [Management.Automation.Language.TypeExpressionAst]) { $m.type = [string]$n.Expression.TypeName.FullName }
        [void]$methods.Add($m)
      }
      'MemberExpressionAst' {
        if ($n.Member -isnot [Management.Automation.Language.StringConstantExpressionAst]) { [void]$features.Add('dynamic-member') }
        elseif ($n.Member.Value -in 'psbase', 'psadapted') { [void]$features.Add('raw object access (' + $n.Member.Value + ')') }
      }
      'TypeExpressionAst' { [void]$types.Add([string]$n.TypeName.FullName) }
      'TypeConstraintAst' { [void]$types.Add([string]$n.TypeName.FullName) }
      'AttributeAst' { [void]$features.Add('attribute') }
      'AssignmentStatementAst' { [void]$assigns.Add((Get-AssignKind $n.Left)) }
      'UnaryExpressionAst' {
        if ($n.TokenKind -in 'PlusPlus', 'MinusMinus', 'PostfixPlusPlus', 'PostfixMinusMinus') { [void]$assigns.Add((Get-AssignKind $n.Child)) }
      }
      'VariableExpressionAst' {
        if ($n.VariablePath.IsDriveQualified) { [void]$drivevars.Add([string]$n.VariablePath.UserPath) }
      }
      'FunctionDefinitionAst' { [void]$features.Add('function') }
      'TypeDefinitionAst' { [void]$features.Add('class') }
      'UsingStatementAst' { [void]$features.Add('using') }
      'TrapStatementAst' { [void]$features.Add('trap') }
      'DataStatementAst' { [void]$features.Add('data') }
      'DynamicKeywordStatementAst' { [void]$features.Add('dynamic-keyword') }
      'UsingExpressionAst' { [void]$features.Add('using-expression') }
      'ForEachStatementAst' { [void]$assigns.Add((Get-AssignKind $n.Variable)) }
    }
  }
  return @{ errors = $errors; commands = $commands; redirs = $redirs; methods = $methods; types = $types; assigns = $assigns; drivevars = $drivevars; features = $features }
}

while ($true) {
  $line = $in.ReadLine()
  if ($null -eq $line) { break }
  try {
    $src = $utf8.GetString([Convert]::FromBase64String($line))
    $json = ConvertTo-Json -InputObject (Analyze $src) -Compress -Depth 6
  } catch {
    $json = ConvertTo-Json -InputObject @{ fatal = [string]$_ } -Compress
  }
  $out.WriteLine(($json -replace "[\r\n]", ' '))
}
