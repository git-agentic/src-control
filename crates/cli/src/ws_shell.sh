# scgo NAME [--setup COMMAND]: open the sc workspace NAME and go there.
scgo() {
    local dir
    dir=$(command sc ws open "$@") || return
    case $dir in
        /*) cd -- "$dir" ;;
        *) printf '%s\n' "$dir" ;; # --help
    esac
}
_scgo_names() {
    command sc ws list 2>/dev/null | command sed -n 's/^session \([^ ]*\) base:.*/\1/p'
}
if [ -n "${ZSH_VERSION:-}" ]; then
    _scgo() { compadd -- "${(@f)$(_scgo_names)}"; }
    if command -v compdef >/dev/null 2>&1; then compdef _scgo scgo; fi
elif [ -n "${BASH_VERSION:-}" ]; then
    _scgo() {
        local name
        COMPREPLY=()
        [ "$COMP_CWORD" = 1 ] || return 0
        # Not `compgen -W`: it would run a $(command) in a name.
        while IFS= read -r name; do
            if [[ $name == "${COMP_WORDS[1]}"* ]]; then
                COMPREPLY+=("$(printf %q "$name")")
            fi
        done < <(_scgo_names)
    }
    complete -F _scgo scgo
fi
