import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';

export function MarkdownRenderer({ content, className = '' }: { content: string; className?: string }) {
  return (
    <div className={`text-xs text-slate-800 leading-relaxed space-y-2.5 ${className}`}>
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          h1: ({ children }) => <h1 className="text-base font-bold text-slate-900 mt-3 first:mt-0">{children}</h1>,
          h2: ({ children }) => <h2 className="text-sm font-bold text-slate-900 mt-3 first:mt-0 border-b border-slate-200 pb-1">{children}</h2>,
          h3: ({ children }) => <h3 className="text-xs font-bold text-slate-900 mt-2.5 first:mt-0">{children}</h3>,
          h4: ({ children }) => <h4 className="text-xs font-semibold text-slate-800 mt-2 first:mt-0">{children}</h4>,
          p: ({ children }) => <p className="text-xs text-slate-700 leading-relaxed">{children}</p>,
          ul: ({ children }) => <ul className="list-disc pl-5 space-y-1 text-slate-700">{children}</ul>,
          ol: ({ children }) => <ol className="list-decimal pl-5 space-y-1 text-slate-700">{children}</ol>,
          li: ({ children }) => <li className="leading-relaxed">{children}</li>,
          strong: ({ children }) => <strong className="font-semibold text-slate-900">{children}</strong>,
          blockquote: ({ children }) => (
            <blockquote className="border-l-3 border-slate-300 pl-3 py-0.5 text-slate-600 bg-slate-50 rounded-r">
              {children}
            </blockquote>
          ),
          hr: () => <hr className="border-slate-200 my-2.5" />,
          a: ({ href, children }) => (
            <a
              href={href}
              target="_blank"
              rel="noreferrer"
              className="text-blue-700 hover:text-blue-900 underline decoration-blue-300"
            >
              {children}
            </a>
          ),
          table: ({ children }) => (
            <div className="overflow-x-auto my-2 rounded-lg border border-slate-200">
              <table className="w-full text-left text-xs border-collapse">{children}</table>
            </div>
          ),
          thead: ({ children }) => <thead className="bg-slate-50 text-slate-700 border-b border-slate-200">{children}</thead>,
          tbody: ({ children }) => <tbody className="divide-y divide-slate-200 bg-surface">{children}</tbody>,
          th: ({ children }) => <th className="px-3 py-1.5 font-semibold text-slate-800">{children}</th>,
          td: ({ children }) => <td className="px-3 py-1.5 text-slate-700 align-top">{children}</td>,
          pre: ({ children }) => (
            <pre className="p-2.5 rounded-lg bg-slate-100 border border-slate-200 font-mono text-[11px] text-slate-900 overflow-x-auto my-1.5">
              {children}
            </pre>
          ),
          code: ({ className: codeClass, children, ...props }) => {
            const isBlock = Boolean(codeClass && codeClass.includes('language-'));
            if (isBlock) {
              return (
                <code className="font-mono text-[11px] text-slate-900" {...props}>
                  {children}
                </code>
              );
            }
            return (
              <code
                className="px-1 py-0.5 rounded bg-slate-100 border border-slate-200 font-mono text-[11px] text-slate-900"
                {...props}
              >
                {children}
              </code>
            );
          },
        }}
      >
        {content}
      </ReactMarkdown>
    </div>
  );
}
