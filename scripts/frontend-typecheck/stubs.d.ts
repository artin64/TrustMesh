// Minimal, permissive declarations of the third-party packages, used ONLY by scripts/frontend-typecheck
// (the real packages cannot be installed offline). They make `tsc` verify TrustMesh's own code:
// first-party types, props, function signatures and property names. React/DOM event typing is deliberately loose.
declare module "react" {
  export type ReactNode = any;
  export type FormEvent<T = any> = { preventDefault(): void; target: any; currentTarget: any };
  export interface Attrs { onChange?: (e: any) => void; onClick?: (e: any) => void; onSubmit?: (e: any) => void; onKeyDown?: (e: any) => void; onDragOver?: (e: any) => void; onDragLeave?: (e: any) => void; onDrop?: (e: any) => void; [k: string]: any }
  export type ButtonHTMLAttributes<T> = Attrs;
  export type InputHTMLAttributes<T> = Attrs;
  export type SelectHTMLAttributes<T> = Attrs;
  export type TextareaHTMLAttributes<T> = Attrs;
  export function useState<S>(initial: S | (() => S)): [S, (v: S | ((prev: S) => S)) => void];
  export function useEffect(fn: () => void | (() => void), deps?: readonly unknown[]): void;
  export function useMemo<T>(fn: () => T, deps: readonly unknown[]): T;
  export function useCallback<T extends (...a: any[]) => any>(fn: T, deps: readonly unknown[]): T;
  export interface Context<T> { Provider: (props: { value: T; children?: any }) => any }
  export function createContext<T>(def: T): Context<T>;
  export function useContext<T>(ctx: Context<T>): T;
  const React: { StrictMode: (props: { children?: any }) => any };
  export default React;
}
declare module "react/jsx-runtime" {
  export const jsx: any; export const jsxs: any; export const Fragment: any;
  export namespace JSX { interface Element {} interface IntrinsicElements { [name: string]: { onChange?: (e: any) => void; onClick?: (e: any) => void; onSubmit?: (e: any) => void; onKeyDown?: (e: any) => void; onDragOver?: (e: any) => void; onDragLeave?: (e: any) => void; onDrop?: (e: any) => void; [k: string]: any } } interface ElementChildrenAttribute { children: {} } interface IntrinsicAttributes { key?: any } }
}
declare module "react-dom/client" { export function createRoot(el: Element): { render(node: any): void }; }
declare module "react-router-dom" {
  export const Link: (props: { to: any; children?: any; [k: string]: any }) => any;
  export const NavLink: (props: { to: any; end?: boolean; className?: string | ((p: { isActive: boolean }) => string); children?: any; onClick?: (e: any) => void; [k: string]: any }) => any;
  export const Navigate: (props: { to: any; replace?: boolean; state?: any }) => any;
  export const Outlet: () => any;
  export const RouterProvider: (props: { router: any }) => any;
  export function createBrowserRouter(routes: any[]): any;
  export function useNavigate(): (to: any, opts?: { replace?: boolean; state?: any }) => void;
  export function useParams(): Readonly<Record<string, string | undefined>>;
  export function useLocation(): { pathname: string; search: string; state: any };
  export function useSearchParams(): [URLSearchParams, (next: URLSearchParams | Record<string, string>) => void];
}
declare module "@tanstack/react-query" {
  export class QueryClient { constructor(opts?: any); clear(): void; setQueryData(key: readonly unknown[], data: any): void; invalidateQueries(f?: { queryKey?: readonly unknown[] }): Promise<void>; }
  export const QueryClientProvider: (props: { client: QueryClient; children?: any }) => any;
  export function useQueryClient(): QueryClient;
  export interface UseQueryResult<TData, TError = Error> {
    data: TData | undefined; isLoading: boolean; isError: boolean; isSuccess: boolean; isPending: boolean; error: TError | null; refetch: () => Promise<unknown>;
  }
  export function useQuery<TData = unknown>(opts: { queryKey: readonly unknown[]; queryFn: () => Promise<TData> | TData; enabled?: boolean; refetchInterval?: number; staleTime?: number; placeholderData?: (prev: TData | undefined) => TData | undefined }): UseQueryResult<TData, Error>;
  export interface UseMutationResult<TData, TError, TVariables> {
    mutate: (v: TVariables) => void; mutateAsync: (v: TVariables) => Promise<TData>; isPending: boolean; isError: boolean; isSuccess: boolean;
    error: TError | null; data: TData | undefined; variables: TVariables | undefined; reset: () => void;
  }
  export function useMutation<TData = unknown, TError = Error, TVariables = void>(opts: { mutationFn: (v: TVariables) => Promise<TData>; onSuccess?: (data: TData, v: TVariables) => unknown; onError?: (e: TError) => unknown }): UseMutationResult<TData, TError, TVariables>;
}
declare module "zod" {
  export const z: any;
  export interface ZodError { issues: { path: (string | number)[]; message: string }[] }
}

declare module "*.css";
