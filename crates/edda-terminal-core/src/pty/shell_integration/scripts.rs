//! Shell-specific OSC integration snippets.
pub(super) const ZSH_SCRIPT: &str = r#"[[ -n "$EDDA_SHELL_INTEGRATION_LOADED" ]] && return
EDDA_SHELL_INTEGRATION_LOADED=1
autoload -Uz add-zsh-hook
__edda_osc7() {
  emulate -L zsh
  local LC_ALL=C str="$PWD" out="" i ch hex
  for (( i = 1; i <= ${#str}; i++ )); do
    ch="$str[i]"
    case "$ch" in
      [a-zA-Z0-9._~/-]) out+="$ch" ;;
      *) printf -v hex '%%%02X' "'$ch"; out+="$hex" ;;
    esac
  done
  printf '\033]7;file://%s%s\007' "${HOST:-localhost}" "$out"
}
__edda_precmd() {
  local code=$?
  if [[ -n "$__edda_cmd_running" ]]; then
    unset __edda_cmd_running
    printf '\033]133;D;%s\007' "$code"
  fi
  __edda_osc7
  printf '\033]133;A\007'
  return $code
}
__edda_preexec() {
  __edda_cmd_running=1
  printf '\033]133;C\007'
}
add-zsh-hook preexec __edda_preexec
precmd_functions=(__edda_precmd "${(@)precmd_functions:#__edda_precmd}")
PS1="${PS1}%{"$'\033]133;B\007'"%}"
"#;

pub(super) const BASH_SCRIPT: &str = r#"[[ -n "$EDDA_SHELL_INTEGRATION_LOADED" ]] && return
EDDA_SHELL_INTEGRATION_LOADED=1
__edda_osc7() {
  local LC_ALL=C str="$PWD" out="" i ch hex
  for (( i = 0; i < ${#str}; i++ )); do
    ch="${str:i:1}"
    case "$ch" in
      [a-zA-Z0-9._~/-]) out+="$ch" ;;
      *) printf -v hex '%%%02X' "'$ch"; out+="$hex" ;;
    esac
  done
  printf '\033]7;file://%s%s\007' "${HOSTNAME:-localhost}" "$out"
}
__edda_capture_status() {
  __edda_last_status=$?
  return "$__edda_last_status"
}
__edda_prompt_cmd() {
  local code="${__edda_last_status:-$?}"
  if [[ -n "$__edda_cmd_running" ]]; then
    unset __edda_cmd_running
    printf '\033]133;D;%s\007' "$code"
  fi
  __edda_osc7
  printf '\033]133;A\007'
  __edda_in_prompt=1
}
__edda_preexec() {
  if [[ -n "$__edda_in_prompt" ]]; then
    if [[ "$BASH_COMMAND" == "__edda_capture_status"* || "$BASH_COMMAND" == "__edda_prompt_cmd"* ]]; then
      unset __edda_in_prompt
      return
    fi
    unset __edda_in_prompt
    __edda_cmd_running=1
    printf '\033]133;C\007'
  fi
}
trap '__edda_preexec' DEBUG
if [[ "$(declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a"* ]]; then
  PROMPT_COMMAND=(__edda_capture_status "${PROMPT_COMMAND[@]}" __edda_prompt_cmd)
elif [[ -n "$PROMPT_COMMAND" ]]; then
  __edda_orig_prompt_cmd="$PROMPT_COMMAND"
  PROMPT_COMMAND='__edda_capture_status; eval "$__edda_orig_prompt_cmd"; __edda_prompt_cmd'
else
  PROMPT_COMMAND='__edda_capture_status; __edda_prompt_cmd'
fi
PS1="${PS1}\[\033]133;B\007\]"
"#;

pub(super) const FISH_SCRIPT: &str = r#"if not set -q EDDA_SHELL_INTEGRATION_LOADED
    set -g EDDA_SHELL_INTEGRATION_LOADED 1
    function __edda_osc7
        set -l encoded (string replace -ai '%2f' '/' -- (string escape --style=url -- "$PWD"))
        printf '\033]7;file://%s%s\007' (hostname) "$encoded"
    end
    function __edda_fish_prompt --on-event fish_prompt
        set -l code $status
        if set -q __edda_cmd_running
            set -e __edda_cmd_running
            printf '\033]133;D;%s\007' $code
        end
        __edda_osc7
        printf '\033]133;A\007'
        printf '\033]133;B\007'
    end
    function __edda_fish_preexec --on-event fish_preexec
        set -g __edda_cmd_running 1
        printf '\033]133;C\007'
    end
end
"#;

pub(super) const PWSH_SCRIPT: &str = r#"if (-not $global:EDDA_SHELL_INTEGRATION_LOADED) {
    $global:EDDA_SHELL_INTEGRATION_LOADED = $true
    if (-not (Test-Path Variable:Global:__eddaOrigPrompt)) {
        $global:__eddaOrigPrompt = $function:prompt
    }
    if (Get-Command PSConsoleHostReadLine -ErrorAction SilentlyContinue) {
        if (-not (Test-Path Variable:Global:__eddaOrigReadLine)) {
            $global:__eddaOrigReadLine = $function:PSConsoleHostReadLine
            function global:PSConsoleHostReadLine {
                $line = & $global:__eddaOrigReadLine
                $esc = [char]27
                $bel = [char]7
                $global:__eddaCmdRunning = $true
                [Console]::Write("$esc]133;C$bel")
                return $line
            }
        }
    }
    function global:prompt {
        $code = $LASTEXITCODE
        $esc = [char]27
        $bel = [char]7
        if ($global:__eddaCmdRunning) {
            $global:__eddaCmdRunning = $false
            [Console]::Write("$esc]133;D;$code$bel")
        }
        $cwdPath = ($ExecutionContext.SessionState.Path.CurrentFileSystemLocation.Path -replace '\\', '/')
        if ($cwdPath -match '^[A-Za-z]:') { $cwdPath = "/$cwdPath" }
        $encodedPath = ($cwdPath.Split('/') | ForEach-Object {
            if ($_ -match '^[A-Za-z]:$') { $_ } else { [System.Uri]::EscapeDataString($_) }
        }) -join '/'
        $hostName = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { [System.Net.Dns]::GetHostName() }
        [Console]::Write("$esc]7;file://$hostName$encodedPath$bel")
        [Console]::Write("$esc]133;A$bel")
        $out = & $global:__eddaOrigPrompt
        return "$out$esc]133;B$bel"
    }
}
"#;
