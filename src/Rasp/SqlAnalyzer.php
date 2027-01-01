<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * Finds inputs that change the structure of a statement. An input has to stay inside one token (a string literal, a
 * number, an identifier); when it spans several and one of them is an operator, a comment, a broken literal or a
 * dangerous keyword, it is an injection.
 *
 * @internal
 */
final class SqlAnalyzer
{
    private const SPACE = 0;

    private const COMMENT = 1;

    private const STRING = 2;

    private const NUMBER = 3;

    private const IDENTIFIER = 4;

    private const PARAMETER = 5;

    private const PUNCTUATION = 6;

    private const DIGITS = '0123456789';

    private const WORD = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_';

    private const DANGEROUS_WORDS = '~\A(?:or|and|xor|not|union|select|insert|update|delete|drop|truncate|alter|create|exec|execute'
        . '|sleep|pg_sleep|benchmark|waitfor|delay|having|from|where|into|load_file|outfile|dumpfile|information_schema|case|when'
        . '|then|if|like|rlike|regexp|is|null|true|false|declare|shutdown|grant|revoke|limit|offset|procedure|call|handler|set)\z~i';

    /**
     * @var string
     */
    private $query;

    /**
     * @var array<int, array{int, int, int}>|null Kind, start and end of each token
     */
    private $tokens;

    public function __construct(string $query)
    {
        $this->query = $query;
    }

    /**
     * Returns the start and the end of the first occurrence of the input that changes the statement.
     *
     * @return array{int, int}|null
     */
    public function findInjection(string $input): ?array
    {
        $length = \strlen($input);

        if ($length < 2) {
            return null;
        }

        $start = strpos($this->query, $input);

        for ($i = 0; $i < 16 && $start !== false; ++$i) {
            if ($this->changesStructure($start, $start + $length)) {
                return [$start, $start + $length];
            }

            $start = strpos($this->query, $input, $start + 1);
        }

        return null;
    }

    private function changesStructure(int $start, int $end): bool
    {
        if ($this->tokens === null) {
            $this->tokens = $this->tokenize();
        }

        $count = 0;
        $isDangerous = false;

        foreach ($this->tokens as [$kind, $from, $to]) {
            if ($to <= $start) {
                continue;
            }

            if ($from >= $end) {
                break;
            }

            ++$count;

            switch ($kind) {
                case self::COMMENT:
                case self::PARAMETER:
                    $isDangerous = true;
                    break;
                case self::STRING:
                    $isDangerous = $isDangerous || $from < $start || $to > $end;
                    break;
                case self::PUNCTUATION:
                    $isDangerous = $isDangerous || ($this->query[$from] !== ',' && $this->query[$from] !== '.');
                    break;
                case self::IDENTIFIER:
                    $isDangerous = $isDangerous || preg_match(self::DANGEROUS_WORDS, substr($this->query, $from, $to - $from)) === 1;
                    break;
            }

            if ($count > 1 && $isDangerous) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<int, array{int, int, int}>
     */
    private function tokenize(): array
    {
        $tokens = [];
        $length = \strlen($this->query);

        for ($i = 0; $i < $length;) {
            [$kind, $end] = $this->readToken($i, $length);
            $tokens[] = [$kind, $i, $end];
            $i = $end;
        }

        return $tokens;
    }

    /**
     * @return array{int, int}
     */
    private function readToken(int $i, int $length): array
    {
        $query = $this->query;
        $char = $query[$i];
        $next = $i + 1 < $length ? $query[$i + 1] : '';
        $space = strspn($query, " \t\n\r\f", $i);

        if ($space > 0) {
            return [self::SPACE, $i + $space];
        }

        if ($char === '#' || ($char === '-' && $next === '-')) {
            return [self::COMMENT, $i + strcspn($query, "\n", $i)];
        }

        if ($char === '/' && $next === '*') {
            $end = $i + 2 < $length ? strpos($query, '*/', $i + 2) : false;

            return [self::COMMENT, $end === false ? $length : $end + 2];
        }

        if ($char === '\'' || $char === '"' || $char === '`') {
            return [self::STRING, $this->findQuoteEnd($i, $length)];
        }

        if ($char === '$') {
            return $this->readDollar($i, $length);
        }

        if ($char === '?') {
            return [self::PARAMETER, $i + 1];
        }

        if ($char === ':' || $char === '@') {
            $word = strspn($query, self::WORD, $i + 1);
            $isCast = $char === ':' && $i > 0 && $query[$i - 1] === ':';

            return $word > 0 && !$isCast ? [self::PARAMETER, $i + 1 + $word] : [self::PUNCTUATION, $i + 1];
        }

        if (strpos(self::DIGITS, $char) !== false || ($char === '.' && $next !== '' && strpos(self::DIGITS, $next) !== false)) {
            return [self::NUMBER, $i + 1 + strspn($query, substr(self::WORD, 0, -1) . '.', $i + 1)];
        }

        if (\ord($char) >= 0x80 || strpos(self::WORD, $char) !== false) {
            $end = $i + 1;

            while ($end < $length && (\ord($query[$end]) >= 0x80 || $query[$end] === '$' || strpos(self::WORD, $query[$end]) !== false)) {
                ++$end;
            }

            return [self::IDENTIFIER, $end];
        }

        return [self::PUNCTUATION, $i + 1];
    }

    private function findQuoteEnd(int $i, int $length): int
    {
        $quote = $this->query[$i];
        $stop = $quote === '`' ? '`' : $quote . '\\';

        for (++$i; $i < $length;) {
            $i += strcspn($this->query, $stop, $i);

            if ($i >= $length) {
                break;
            }

            $isDoubledQuote = $i + 1 < $length && $this->query[$i + 1] === $quote;

            if ($this->query[$i] === $quote && !$isDoubledQuote) {
                return $i + 1;
            }

            $i += 2;
        }

        return $length;
    }

    /**
     * Reads a positional parameter ($1) or a dollar-quoted string ($tag$...$tag$).
     *
     * @return array{int, int}
     */
    private function readDollar(int $i, int $length): array
    {
        $digits = strspn($this->query, self::DIGITS, $i + 1);

        if ($digits > 0) {
            return [self::PARAMETER, $i + 1 + $digits];
        }

        $tagEnd = $i + 1 + strspn($this->query, self::WORD, $i + 1);

        if ($tagEnd >= $length || $this->query[$tagEnd] !== '$') {
            return [self::PUNCTUATION, $i + 1];
        }

        $tag = substr($this->query, $i, $tagEnd + 1 - $i);
        $end = strpos($this->query, $tag, $tagEnd + 1);

        return [self::STRING, $end === false ? $length : $end + \strlen($tag)];
    }
}
