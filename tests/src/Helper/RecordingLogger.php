<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Helper;

use Psr\Log\AbstractLogger;
use Stringable;

/** Keeps every entry it receives: the level, the message and the context's text values. */
final class RecordingLogger extends AbstractLogger
{
    /** @var list<array{level: string, message: string, context: array<string, string>}> */
    public private(set) array $entries = [];

    #[\Override]
    public function log($level, string|Stringable $message, array $context = []): void
    {
        $kept = [];
        foreach (array_keys($context) as $key) {
            if (!is_string($key) || !is_string($context[$key] ?? null)) {
                continue;
            }

            $kept[$key] = $context[$key];
        }

        $this->entries[] = [
            'level' => is_string($level) ? $level : 'unknown',
            'message' => (string) $message,
            'context' => $kept,
        ];
    }
}
