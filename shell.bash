# The initializer contains only function definitions and the local CLI path.
if [[ -z ${BASH_VERSION-} ]] || (( BASH_VERSINFO[0]*100+BASH_VERSINFO[1] < 404 )); then
  printf '%s\n' 'Vibe Alloy activation requires Bash 4.4 or newer.' >&2
  return 2
fi
declare -gA _va_before _va_flags _va_active

vibealloy() {
  case ${1-} in
    activate|deactivate)
      if [[ $- == *x* || $- == *a* ]]; then
        printf '%s\n' 'Disable shell tracing and automatic export before changing credentials.' >&2
        return 2
      fi ;;
    status)
      if [[ ${2-} == --active && $# == 2 ]]; then
        local service
        for service in "${!_va_active[@]}"; do printf '%s\n' "${_va_active[$service]}"; done
        return 0
      fi
      _va_cli "$@"; return ;;
    *) _va_cli "$@"; return ;;
  esac
  local key decl selector i
  local -a data=() flags=()
  if [[ $1 == activate ]]; then
    shift
    # Read literal NUL-delimited records. Never evaluate credential text.
    mapfile -d '' -t data < <(_va_cli _activate "$@" 3>&1 >/dev/null)
    (( ${#data[@]} > 1 && ${#data[@]} % 3 == 1 )) && [[ ${data[-1]} == DONE ]] || return 1
    for ((i=0; i<${#data[@]}-1; i+=3)); do
      key=${data[i+1]}
      [[ $key =~ ^[A-Z][A-Z0-9_]+$ ]] || return 1
      decl=$(declare -p "$key" 2>/dev/null) || decl=''
      if [[ -n $decl && $decl != "declare -- "* && $decl != "declare -x "* ]]; then
        printf 'Cannot replace special or read-only variable %s\n' "$key" >&2
        return 1
      fi
      flags[i]=${decl:8:2}
    done
    for ((i=0; i<${#data[@]}-1; i+=3)); do
      selector=${data[i]}
      key=${data[i+1]}
      if [[ ! ${_va_flags[$key]+saved} ]]; then
        _va_flags[$key]=${flags[i]}
        if [[ -v $key ]]; then _va_before[$key]=${!key}; fi
      fi
      if [[ $key == GH_TOKEN ]]; then unset GH_TOKEN; else export "$key=${data[i+2]}"; fi
      _va_active[${selector%%:*}]=$selector
    done
    printf '%s\n' 'Activated in this shell.'
  else
    (( $# == 1 )) || return 2
    for key in "${!_va_flags[@]}"; do
      unset "$key" || return 1
      if [[ ${_va_before[$key]+saved} ]]; then printf -v "$key" '%s' "${_va_before[$key]}"; fi
      if [[ ${_va_flags[$key]} == -x ]]; then export "$key"; fi
    done
    _va_before=() _va_flags=() _va_active=()
    printf '%s\n' 'Deactivated in this shell.'
  fi
}
