<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * Finds inputs that break out of their place in a command.
 *
 * @internal
 */
final class CommandAnalyzer
{
    private const SHELLS = ['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'busybox', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe'];

    private const SCRIPT_OPTIONS = ['-c', '/c', '/k', '-command', '-encodedcommand'];

    /**
     * @var string
     */
    private $command;

    /**
     * @var string[]
     */
    private $args;

    /**
     * @var string|null The text a shell parses, or null when none is involved
     */
    private $script;

    /**
     * @var bool Whether cmd.exe parses the script
     */
    private $usesCmdRules;

    /**
     * @param string        $command   A shell command line, or the program when $args is given
     * @param string[]|null $args      The arguments of a program started without a shell
     * @param bool|null     $isWindows Defaults to the current platform
     */
    public function __construct(string $command, ?array $args, ?bool $isWindows = null)
    {
        $isWindows = $isWindows ?? \PHP_OS_FAMILY === 'Windows';
        $this->command = $command;
        $this->args = $args === null ? [] : array_values($args);

        if ($args === null) {
            $this->script = $command;
            $this->usesCmdRules = $isWindows;

            return;
        }

        $name = strtolower((string) substr($command, (int) strrpos(strtr('/' . $command, '\\', '/'), '/')));
        $this->usesCmdRules = $isWindows && preg_match('~\A(?:cmd|cmd\.exe|.*\.bat|.*\.cmd)\z~s', $name) === 1;

        if (\in_array($name, self::SHELLS, true)) {
            $this->script = $this->findScriptArgument();
        } elseif ($this->usesCmdRules) {
            // Windows runs batch files through cmd.exe, with the arguments as its command line.
            $this->script = implode(' ', $this->args);
        }
    }

    /**
     * Returns the violated rule with the offending text and the position of the input in it.
     *
     * @return array{string, string, int, int}|null
     */
    public function findInjection(string $input): ?array
    {
        $length = \strlen($input);

        if ($length === 0) {
            return null;
        }

        if ($this->command === $input) {
            return ['cmdi.sink_binary', $input, 0, $length];
        }

        if ($this->script !== null) {
            $start = strpos($this->script, $input);

            for ($i = 0; $i < 16 && $start !== false; ++$i) {
                $isBreakout = $this->usesCmdRules
                    ? self::breaksOutOfCmd($this->script, $start, $start + $length)
                    : self::breaksOutOfShell($this->script, $start, $start + $length);

                if ($isBreakout) {
                    return ['cmdi.sink_shell', $this->script, $start, $start + $length];
                }

                $start = strpos($this->script, $input, $start + 1);
            }

            return null;
        }

        if (preg_match('~\A-(?:[a-zA-Z]|-.)~s', $input) === 1 && \in_array($input, $this->args, true)) {
            return ['cmdi.sink_argument', $input, 0, $length];
        }

        return null;
    }

    /**
     * Finds the script of `sh -c script`, `cmd /c script` and `powershell -Command script`.
     */
    private function findScriptArgument(): ?string
    {
        foreach ($this->args as $i => $arg) {
            if (isset($this->args[$i + 1]) && \in_array(strtolower($arg), self::SCRIPT_OPTIONS, true)) {
                return implode(' ', \array_slice($this->args, $i + 1));
            }
        }

        return null;
    }

    /**
     * Whether the input at [$start, $end) has a metacharacter outside quotes, closes its quotes or expands inside
     * double quotes.
     */
    private static function breaksOutOfShell(string $script, int $start, int $end): bool
    {
        $quote = '';

        for ($i = 0; $i < $end; ++$i) {
            $char = $script[$i];
            $isInput = $i >= $start;

            if ($quote === '\'') {
                if ($char === '\'') {
                    if ($isInput) {
                        return true;
                    }

                    $quote = '';
                }
            } elseif ($quote === '"') {
                if ($isInput && ($char === '"' || $char === '`' || $char === '$')) {
                    return true;
                }

                if ($char === '"') {
                    $quote = '';
                } elseif ($char === '\\') {
                    ++$i;
                }
            } elseif ($isInput && strpos(";|&`$()<>\n\r", $char) !== false) {
                return true;
            } elseif ($char === '\'' || $char === '"') {
                $quote = $char;
            } elseif ($char === '\\') {
                ++$i;
            }
        }

        return false;
    }

    /**
     * The same for cmd.exe, where & | < > ^ are special outside double quotes, and %, a double quote and line breaks
     * are special everywhere. Single quotes and backslashes are ordinary characters.
     */
    private static function breaksOutOfCmd(string $script, int $start, int $end): bool
    {
        $isQuoted = false;

        for ($i = 0; $i < $end; ++$i) {
            $char = $script[$i];
            $isInput = $i >= $start;

            if ($isInput && strpos("\"%\n\r", $char) !== false) {
                return true;
            }

            if ($char === '"') {
                $isQuoted = !$isQuoted;
            } elseif (!$isQuoted) {
                if ($isInput && strpos('&|<>^', $char) !== false) {
                    return true;
                }

                if ($char === '^') {
                    ++$i;
                }
            }
        }

        return false;
    }
}
