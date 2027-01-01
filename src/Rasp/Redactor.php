<?php

declare(strict_types=1);

namespace MyTraceLight\Rasp;

/**
 * Cuts the reported excerpt out of a payload and masks emails, long tokens and long digit runs in it.
 *
 * @internal
 */
final class Redactor
{
    private const CONTEXT = 40;

    private const MAX_LENGTH = 160;

    private const MAX_WORD_LENGTH = 256;

    private const TOKEN_CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-';

    private function __construct()
    {
    }

    public static function sample(string $text, int $start, int $end): string
    {
        $length = \strlen($text);
        $from = max($start - self::CONTEXT, 0);
        $to = min($end + self::CONTEXT, $length);

        // Widen to whole words so that complete emails and tokens are seen and masked.
        for ($i = 0; $from > 0 && $i < self::MAX_WORD_LENGTH && self::isWordChar($text[$from - 1]); ++$i) {
            --$from;
        }

        for ($i = 0; $to < $length && $i < self::MAX_WORD_LENGTH && self::isWordChar($text[$to]); ++$i) {
            ++$to;
        }

        $excerpt = substr($text, $from, $to - $from);
        $result = self::redact($excerpt, $isCut);

        return ($from > 0 ? '…' : '') . $result . ($isCut || $to < $length ? '…' : '');
    }

    /**
     * @param-out bool $isCut
     */
    private static function redact(string $text, ?bool &$isCut): string
    {
        $length = \strlen($text);
        $result = '';
        $i = 0;

        while ($i < $length && $i < self::MAX_LENGTH) {
            if (strpos(self::TOKEN_CHARS, $text[$i]) === false) {
                $result .= \ord($text[$i]) < 0x20 || $text[$i] === "\x7F" ? ' ' : $text[$i];
                ++$i;

                continue;
            }

            $wordLength = strspn($text, self::TOKEN_CHARS . '.@%+', $i);
            $word = substr($text, $i, $wordLength);
            $at = strpos($word, '@');

            if ($at !== false && $at > 0 && strpos($word, '.', $at) !== false) {
                $result .= '***@***';
            } else {
                $result .= self::maskTokens($word);
            }

            $i += $wordLength;
        }

        $isCut = $i < $length;

        if (\strlen($result) > 2 * self::MAX_LENGTH) {
            $result = substr($result, 0, 2 * self::MAX_LENGTH);
            $isCut = true;
        }

        return mb_scrub($result, 'UTF-8');
    }

    private static function maskTokens(string $word): string
    {
        $result = '';
        $length = \strlen($word);

        for ($i = 0; $i < $length;) {
            $runLength = strspn($word, self::TOKEN_CHARS, $i);
            $run = substr($word, $i, $runLength);

            if ($runLength >= 6 && strspn($run, '0123456789') === $runLength) {
                $result .= substr($run, 0, 2) . '****';
            } elseif ($runLength >= 24) {
                $result .= substr($run, 0, 4) . '***';
            } else {
                $result .= $run;
            }

            $i += $runLength;

            if ($i < $length) {
                $result .= $word[$i];
                ++$i;
            }
        }

        return $result;
    }

    private static function isWordChar(string $char): bool
    {
        return \ord($char) >= 0x80 || strpos(self::TOKEN_CHARS . '.@%+', $char) !== false;
    }
}
