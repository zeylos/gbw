# Adapted from rbw (https://github.com/doy/rbw), src/bin/rbw/completion/rbw.fish
# Copyright (c) 2021 Jesse Luehrs, MIT license.
function __fish_gbw_get_completion_name
    set -l cmd (commandline -xpc)
    set -e cmd[1] # gbw

    argparse -i folder= f/field= full raw clipboard i/ignorecase h/help l/list-fields -- $cmd
    set -e argv[1] # get

    set -l candidates (command gbw list --fields name,folder,user)
    # if folder is set, filter by it
    if set -q _flag_folder
        set -l kept
        for line in $candidates
            set -l parts (string split \t -- $line)
            test "$parts[2]" = "$_flag_folder"; and set -a kept $line
        end
        set candidates $kept
    end

    switch (count $argv)
        case 0
            # print completion for NAME argument in the format of
            # NAME   (USERNAME [FOLDER])
            for line in $candidates
                set --local parts (string split \t -- $line)

                set --local _name $parts[1]
                set --local _folder $parts[2]
                set --local _user $parts[3]

                if test -n "$_folder"
                    printf '%s\t%s [%s]\n' $_name $_user $_folder
                else
                    printf '%s\t%s\n' $_name $_user
                end
            end
        case 1
            # filter by NAME
            set -l kept
            for line in $candidates
                set -l parts (string split \t -- $line)
                test "$parts[1]" = "$argv[1]"; and set -a kept $line
            end
            set candidates $kept
            # print completion for USER argument in the format of
            # USER   ([FOLDER])
            for line in $candidates
                set --local parts (string split \t -- $line)

                set --local _user $parts[3]
                if test "$_user" != ""
                    # non-empty
                    set --local _folder $parts[2]
                    if test -n "$_folder"
                        printf '%s\t[%s]\n' $_user $_folder
                    else
                        printf '%s\n' $_user
                    end
                end
            end
    end
end

function __fish_gbw_get_completion_fields
    set -l cmd (commandline -xpc)
    set -e cmd[1] # gbw
    if test -z "$(commandline -xpt)"
        set -e cmd[-1] # -f/--field
    end

    argparse -i folder= f/field= full raw clipboard i/ignorecase h/help l/list-fields -- $cmd
    set -e argv[1] # get

    if test (count $argv) -gt 0
        command gbw get "$argv[1]" --list-fields 2>/dev/null
    end
end

complete -f -c gbw -n '__fish_seen_subcommand_from get edit' -a '(__fish_gbw_get_completion_name)'

# Complete options for `gbw get`
complete -f -c gbw -n '__fish_seen_subcommand_from get' -s i -l ignorecase -d 'Ignore case'
complete -f -c gbw -n '__fish_seen_subcommand_from get' -s f -l field -r -d 'Field to get' -a '(__fish_gbw_get_completion_fields)'
complete -f -c gbw -n '__fish_seen_subcommand_from get' -s l -l list-fields -r -d 'List fields in this entry'
complete -f -c gbw -n '__fish_seen_subcommand_from get' -l folder -r -d 'Folder name to search in' -a '(command gbw list --fields folder)'
complete -f -c gbw -n '__fish_seen_subcommand_from get' -l full -d 'Display the notes in addition to the password'
complete -f -c gbw -n '__fish_seen_subcommand_from get' -l raw -d 'Display output as JSON'
complete -f -c gbw -n '__fish_seen_subcommand_from get' -s c -l clipboard -d 'Copy result to clipboard'
complete -f -c gbw -n '__fish_seen_subcommand_from get' -s h -l help -d 'Print help'
